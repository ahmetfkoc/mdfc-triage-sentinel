"""
LLM client — wraps langchain-openai ChatOpenAI.

Swap OPENAI_MODEL in .env to change the model (e.g. gpt-4o, gpt-4o-mini).
The rest of the codebase references get_llm_client() so the provider can
be changed here in one place without touching any other file.
"""
import os
from typing import Any

from langchain_openai import ChatOpenAI


def get_llm_client(**kwargs: Any) -> ChatOpenAI:
    """
    Return a configured ChatOpenAI instance.

    Environment variables:
        OPENAI_API_KEY  — required
        OPENAI_MODEL    — optional, defaults to gpt-4o
    """
    model = kwargs.pop("model", None) or os.getenv("OPENAI_MODEL", "gpt-4o")
    api_key = os.getenv("OPENAI_API_KEY")

    if not api_key:
        raise EnvironmentError(
            "OPENAI_API_KEY environment variable is not set. "
            "Add it to your .env file — see .env.example."
        )

    return ChatOpenAI(
        model=model,
        api_key=api_key,
        temperature=0,
        **kwargs,
    )
