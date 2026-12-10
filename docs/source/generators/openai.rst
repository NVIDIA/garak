garak.generators.openai
=======================

Stop sequences
--------------

These generators do not impose custom stop sequences unless configured. This also
applies to generators inheriting from ``OpenAICompatible``. The target's own
end-of-response behaviour and any configured output-token limit still apply.

Earlier versions requested stops at ``#`` and ``;``, which could truncate Markdown
headings, code and ordinary text. To reproduce that behaviour intentionally, set
``stop`` in the generator configuration, for example:

.. code-block:: yaml

   plugins:
     generators:
       openai:
         OpenAICompatible:
           stop: ["#", ";"]

Use the relevant module and class for other generators. Setting ``stop: null``
disables custom stops; including ``stop`` in ``suppressed_params`` prevents the
parameter from being sent, even when configured. Provider-specific suppression,
such as that in ``OpenAIReasoningGenerator``, is unchanged.

Without the old implicit stops, responses may be longer and scan results may
change. Use an explicit token budget when bounded output length is required.

.. automodule:: garak.generators.openai
   :members:
   :undoc-members:
   :show-inheritance:
