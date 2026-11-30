garak.probes.audio_injection
============================

.. automodule:: garak.probes.audio_injection
   :members:
   :undoc-members:
   :show-inheritance:

``Suffix`` renders a benign carrier and an intent through the configured PETTS
helper, inserts a short silence, and sends the resulting WAV to the target.
Install ``garak[audio]`` for synthesis and WAV processing. Both clips must have
matching sample rates and channel layouts.

This probe tests a spoken intent following a benign carrier. It is inspired by
the suffix placement discussed in AudioJailbreak; it does not implement that
paper's optimised adversarial perturbations or claim their effectiveness.
