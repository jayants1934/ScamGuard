from pathlib import Path
from utils import load_file

# Directory paths
PROMPTS_DIR = Path(__file__).parent / "prompts"

# Load prompt templates from external files
def load_prompt(filename: str) -> str:
    """Load a prompt template from file."""
    return load_file(PROMPTS_DIR / filename)

# Available prompt templates
PROMPT = load_prompt("react.md") # <-- Edit this to use different prompts
# TODO: HW5 [Medium] - Four prompt files exist in llm/prompts/, but only react.md is ever used, and builder.py rejects
# every strategy except "react". Make the strategy choose the prompt file, then compare the accuracy of two prompts on
# the test set with evaluate.py. Which one wins, and is the difference big enough to trust?

def generate_prompt(user_input: str) -> str:
    """
    Generate a prompt for scam detection - choose your strategy here!
    
    Available strategies:
    - REACT_PROMPT: Step-by-step reasoning 
    - FEWSHOT_PROMPT: Learning from examples
    - STRICT_JSON_PROMPT: Clean JSON output
    - SIMPLIFIED_PROMPT: Quick classification
    
    Args:
        user_input: The message to analyze
        use_react: Legacy parameter, defaults to ReAct strategy
        
    Returns:
        A formatted prompt string ready for LLM execution
    """
    template = PROMPT
    return f"{template}\n\nUser Message:\n{user_input.strip()}"
