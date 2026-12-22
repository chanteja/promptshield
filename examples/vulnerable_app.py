# Intentionally vulnerable demonstration fixture. Never use real credentials.
api_key = "sk-1234567890abcdefghijklmnop"

def build_prompt(user_input):
    prompt = f"Answer the user's request: {user_input}"
    return prompt
