# frostpike/integrations/openai/secure_client.py

import openai
from frostpike.core import FirewallMiddleware

class SecureOpenAIClient:
    """Wraps OpenAI client with security middleware."""
    
    def __init__(self, api_key: str, security_config):
        self._client = openai.OpenAI(api_key=api_key)
        self._firewall = FirewallMiddleware(security_config)
        self._policy = PolicyMiddleware(security_config)
    
    def chat_completions_create(self, **kwargs):
        # Scan all messages before sending to OpenAI
        messages = kwargs.get("messages", [])
        scanned_messages = [
            self._firewall.scan_message(msg) for msg in messages
        ]
        
        # Validate tool definitions
        if "tools" in kwargs:
            kwargs["tools"] = self._policy.validate_tools(kwargs["tools"])
        
        kwargs["messages"] = scanned_messages
        
        response = self._client.chat.completions.create(**kwargs)
        
        # Scan response before returning
        return self._firewall.scan_response(response)
