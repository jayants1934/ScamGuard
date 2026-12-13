"""Prompt building functions for scam detection."""

from llm.prompts import MessageContext, generate_prompt


def build_prompt(
    message: str, strategy: str = "react", *, context: MessageContext | None = None
) -> str:
    """
    Build a prompt for the given message based on strategy.
    
    Args:
        message: The input message to create a prompt for
        strategy: The prompting strategy to use
        context: Optional channel and sender details
        
    Returns:
        A formatted prompt string ready for LLM execution
    """
    if strategy == "react":
        return generate_prompt(message, context=context)
    else:
        raise NotImplementedError(f"Strategy '{strategy}' is not supported yet.")

