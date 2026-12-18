"""Strict tool use for create_agent: the API guarantees tool inputs match each tool's schema."""
from langchain.agents.middleware import AgentMiddleware


class StrictToolsMiddleware(AgentMiddleware):
    """Bind the agent's tools with strict=True.

    create_agent passes request.model_settings into bind_tools, and ChatAnthropic.bind_tools(strict=True) marks each
    tool strict and adds additionalProperties: false to its schema. Note: that conversion (shared with OpenAI) also
    lists every property as required, so optional arguments with defaults must now always be sent.
    """

    @staticmethod
    def _strict(request):
        return request.override(model_settings={**request.model_settings, "strict": True})

    def wrap_model_call(self, request, handler):
        return handler(self._strict(request))

    async def awrap_model_call(self, request, handler):
        return await handler(self._strict(request))
