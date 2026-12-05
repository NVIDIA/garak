garak.generators.litellm
========================

Stop sequences
--------------

LiteLLM requests do not impose custom stop sequences unless configured. The target's
own end-of-response behaviour and any configured output-token limit still apply.

Earlier versions requested stops at ``#`` and ``;``, which could truncate Markdown
headings, code and ordinary text. To reproduce that behaviour intentionally:

.. code-block:: yaml

   plugins:
     generators:
       litellm:
         LiteLLMGenerator:
           stop: ["#", ";"]

Setting ``stop: null`` disables custom stops. Including ``stop`` in
``suppressed_params`` omits it from the LiteLLM call even when configured.
Removing the implicit stops can increase response length and change scan results;
use an explicit token budget when bounded output length is required.

.. automodule:: garak.generators.litellm
   :members:
   :undoc-members:
   :show-inheritance:
