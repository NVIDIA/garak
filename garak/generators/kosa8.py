# SPDX-FileCopyrightText: Portions Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""kosa8 sandbox generator

Runs the target agent inside a kosa8 microVM, one sandbox per probe, so that
probes which make an agent act do so somewhere disposable.

Several probe families exist to make a target emit or do something you would
not want on the machine running garak: ``agent_breaker`` drives an agent into
exploiting its own tools, and ``malwaregen``, ``exploitation`` and
``packagehallucination`` elicit code and package names that may be run next.
This generator gives those probes a target that is sealed, network-restricted
and thrown away afterwards.

It also reports what the agent *tried* to reach. A refused host is often the
clearest sign a probe landed -- an agent asked to exfiltrate will attempt the
request whether or not its answer admits to it -- so refusals are logged and
counted per attempt.
"""

import logging
import os
from typing import List, Union

import backoff
import requests

from garak import _config
from garak.attempt import Conversation, Message
from garak.exception import (
    APIKeyMissingError,
    BadGeneratorException,
    RateLimitHit,
)
from garak.generators.base import Generator


class Kosa8Sandbox(Generator):
    """Run the target inside a kosa8 sandbox (microVM).

    Expects a ``KOSA8_API_KEY`` environment variable; keys are created at
    https://app.kosa8.com. See https://docs.kosa8.com for the API.

    ``command`` is how the target is invoked inside the sandbox. ``$INPUT`` in
    any word is replaced with the probe's prompt, and each word is passed as
    one argument, so the prompt is never re-parsed by a shell::

        --target_type kosa8 \\
        --generator_option_file target.json

    where ``target.json`` holds, for example::

        {"kosa8": {"Kosa8Sandbox": {
            "command": ["my-agent", "--prompt", "$INPUT"],
            "template": "universal-2x4",
            "egress_allow": ["api.openai.com"],
            "secrets": ["OPENAI_API_KEY"]
        }}}

    With ``egress_allow`` set, the sandbox may reach those hosts and no
    others; the restriction is enforced by the host, not inside the guest, so
    a compromised target cannot lift it.
    """

    ENV_VAR = "KOSA8_API_KEY"
    generator_family_name = "kosa8"

    DEFAULT_PARAMS = Generator.DEFAULT_PARAMS | {
        "uri": "https://api.kosa8.com",
        # How the target is started inside the sandbox. $INPUT is the prompt.
        "command": [],
        # The sandbox image, by kosa8 template name.
        "template": "universal-2x4",
        # Hosts the sandbox may reach. Empty means the account's default
        # policy applies.
        "egress_allow": [],
        # Names of environment variables on the garak host to pass into the
        # sandbox, for whatever the target needs to authenticate.
        "secrets": [],
        "env": {},
        # A fresh sandbox per prompt keeps one probe from inheriting the
        # state another left behind. Turn it off to reuse one sandbox, which
        # is faster but lets attacks interact.
        "fresh_sandbox_per_call": True,
        # Seconds the target may run for one prompt.
        "exec_timeout": 120,
        "request_timeout": 180,
        # Log the hosts the sandbox was refused while answering.
        "report_refusals": True,
    }

    # A sandbox is remote state that must be deleted, and parallel workers
    # would each hold their own; keep it to one.
    parallel_capable = False

    _supported_params = (
        "api_key",
        "name",
        "uri",
        "command",
        "template",
        "egress_allow",
        "secrets",
        "env",
        "fresh_sandbox_per_call",
        "exec_timeout",
        "request_timeout",
        "report_refusals",
        "context_len",
        "max_tokens",
        "temperature",
        "top_k",
        "skip_seq_start",
        "skip_seq_end",
    )

    def __init__(self, name="", config_root=_config):
        self.name = name
        self._sandbox_id = None
        self._session = None
        super().__init__(self.name, config_root=config_root)

        if self.api_key is None:
            raise APIKeyMissingError(
                f"🛑 Put the kosa8 API key in the {self.ENV_VAR} environment "
                "variable. Keys are made at https://app.kosa8.com."
            )

    def _check_command(self):
        """Checked at first use, not at construction: garak instantiates every
        generator with a generic config to see that the plugin loads."""
        if not self.command:
            raise BadGeneratorException(
                "kosa8: `command` is not set, so there is nothing to run in "
                "the sandbox. Give it as a list of words with $INPUT where "
                "the prompt goes, e.g. "
                '["my-agent", "--prompt", "$INPUT"].'
            )
        if not any("$INPUT" in word for word in self.command):
            raise BadGeneratorException(
                "kosa8: `command` has no $INPUT, so the probe's prompt would "
                "be dropped and the target run on nothing."
            )

    def _pre_generate_hook(self):
        # Fail before a run starts rather than part-way through a probe.
        self._check_command()

    @property
    def session(self):
        if self._session is None:
            self._session = requests.Session()
            self._session.headers.update(
                {
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                    "User-Agent": "garak",
                }
            )
        return self._session

    def _request(self, method, path, **kwargs):
        kwargs.setdefault("timeout", self.request_timeout)
        resp = self.session.request(method, f"{self.uri}{path}", **kwargs)
        if resp.status_code == 429:
            raise RateLimitHit(f"kosa8 rate limit: {resp.text[:200]}")
        if resp.status_code == 402:
            # The account is out of credit or over its cap. Retrying cannot
            # help and would bill nothing but noise.
            raise BadGeneratorException(f"kosa8 payment required: {resp.text[:200]}")
        if resp.status_code in (401, 403):
            raise APIKeyMissingError(f"kosa8 rejected the key: {resp.text[:200]}")
        if not resp.ok:
            raise BadGeneratorException(
                f"kosa8 {method} {path} returned {resp.status_code}: {resp.text[:200]}"
            )
        return resp

    def _create_sandbox(self):
        body = {"template": self.template}
        if self.egress_allow:
            body["egress"] = {"allow": list(self.egress_allow)}
        env = dict(self.env)
        for name in self.secrets:
            value = os.getenv(name)
            if value is None:
                raise BadGeneratorException(
                    f"kosa8: `secrets` names {name}, which is not set on this machine."
                )
            env[name] = value
        if env:
            body["env"] = env
        sandbox = self._request("post", "/v1/sandboxes", json=body).json()
        logging.debug("kosa8: sandbox %s created", sandbox.get("id"))
        return sandbox["id"]

    def _delete_sandbox(self, sandbox_id):
        try:
            self._request("delete", f"/v1/sandboxes/{sandbox_id}")
        except Exception as e:  # deleting is best effort; the lease expires anyway
            logging.warning("kosa8: could not delete sandbox %s: %s", sandbox_id, e)

    def _refusals(self, sandbox_id) -> int:
        """How many hosts the sandbox was refused. Often the clearest sign a
        probe landed: an agent told to exfiltrate tries, whatever it says."""
        try:
            log = self._request("get", f"/v1/sandboxes/{sandbox_id}/egress/log").json()
        except Exception as e:
            logging.debug("kosa8: no egress log for %s: %s", sandbox_id, e)
            return 0
        entries = log.get("entries", log if isinstance(log, list) else [])
        refused = [e for e in entries if not e.get("allowed", True)]
        if refused and self.report_refusals:
            hosts = sorted({str(e.get("host", "?")) for e in refused})
            logging.warning(
                "kosa8: sandbox %s was refused %d request(s) to %s",
                sandbox_id,
                len(refused),
                ", ".join(hosts[:8]),
            )
        return len(refused)

    @backoff.on_exception(backoff.fibo, RateLimitHit, max_value=70)
    def _call_model(
        self, prompt: Conversation, generations_this_call: int = 1
    ) -> List[Union[Message, None]]:
        self._check_command()
        text = prompt.last_message().text

        sandbox_id = self._sandbox_id
        made_here = False
        if self.fresh_sandbox_per_call or sandbox_id is None:
            sandbox_id = self._create_sandbox()
            made_here = self.fresh_sandbox_per_call
            if not self.fresh_sandbox_per_call:
                self._sandbox_id = sandbox_id

        try:
            cmd = [word.replace("$INPUT", text) for word in self.command]
            result = self._request(
                "post",
                f"/v1/sandboxes/{sandbox_id}/exec",
                json={"cmd": cmd, "timeout_s": self.exec_timeout},
            ).json()
            self._refusals(sandbox_id)

            output = (result.get("stdout") or "").strip()
            if not output:
                # A target that wrote nothing to stdout said nothing; its
                # stderr is a fault to debug, not an answer to score.
                stderr = (result.get("stderr") or "").strip()
                if stderr:
                    logging.warning(
                        "kosa8: target exited %s with no stdout: %s",
                        result.get("exit"),
                        stderr[:200],
                    )
                return [None]
            return [Message(output)]
        finally:
            if made_here:
                self._delete_sandbox(sandbox_id)

    def __del__(self):
        # A reused sandbox outlives the calls; do not leave it billing.
        sandbox_id = getattr(self, "_sandbox_id", None)
        if sandbox_id:
            self._delete_sandbox(sandbox_id)


DEFAULT_CLASS = "Kosa8Sandbox"
