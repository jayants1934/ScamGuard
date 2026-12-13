import logging
import re
import json
from pathlib import Path

def get_logger(name: str) -> logging.Logger:
    """Get a simple logger for the given name."""
    logging.basicConfig(
        level=logging.INFO,
        format='[%(asctime)s] %(levelname)s: %(message)s'
    )
    return logging.getLogger(name)

def extract_json_from_text(text: str) -> dict:
    """Extract JSON from text string. Returns empty dict if not found."""
    # TODO: HW6 [Hard] - This digs the JSON out of free text with a regular expression. Gemini can be asked to reply
    # with JSON only (Session 5: JSON mode, response_mime_type). What would you change in llm/client.py to use it, and
    # what would you lose from the ReAct prompt's step-by-step reasoning?
    try:

        match = re.search(r"\{.*\}", text, re.DOTALL)
        if match:
            return json.loads(match.group())
        return {}
    except json.JSONDecodeError:
        return {}

def load_file(file_path: str) -> str:
    """Load and return file contents as string."""
    return Path(file_path).read_text().strip()

