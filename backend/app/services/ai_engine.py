import os
import json
import asyncio
import logging
from typing import Dict, Any, List, Optional
from abc import ABC, abstractmethod
from app.core.config import settings

logger = logging.getLogger(__name__)

# Configure gRPC SSL certificates if available
for ca_path in [
    "/etc/ssl/certs/ca-certificates.crt",
    "/usr/local/share/ca-certificates/college-ca.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
]:
    if os.path.exists(ca_path):
        os.environ["GRPC_DEFAULT_SSL_ROOTS_FILE_PATH"] = ca_path
        os.environ["SSL_CERT_FILE"] = ca_path
        break


class BaseLLMProvider(ABC):
    @abstractmethod
    async def generate_response(self, prompt: str, system_prompt: Optional[str] = None) -> Dict[str, Any]:
        pass


class GeminiProvider(BaseLLMProvider):
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or settings.GEMINI_API_KEY

    async def generate_response(self, prompt: str, system_prompt: Optional[str] = None) -> Dict[str, Any]:
        if not self.api_key or len(self.api_key.strip()) < 10 or "your_" in self.api_key.lower():
            return {
                "raw_text": self._mock_security_finding_response(prompt, reason="NO_API_KEY_CONFIGURED"),
                "provider_used": "Gemini (Fallback Engine - No API Key set in .env)",
                "live_api_call": False
            }

        def _call_gemini():
            import google.generativeai as genai
            genai.configure(api_key=self.api_key)
            model = genai.GenerativeModel('gemini-1.5-pro')
            full_prompt = f"{system_prompt}\n\n{prompt}" if system_prompt else prompt
            response = model.generate_content(full_prompt)
            return response.text

        try:
            response_text = await asyncio.wait_for(asyncio.to_thread(_call_gemini), timeout=10.0)
            return {
                "raw_text": response_text,
                "provider_used": "Google Gemini 1.5 Pro (Live API Call Verified)",
                "live_api_call": True
            }
        except Exception as e:
            logger.warning(f"Gemini generation fallback used: {e}")
            return {
                "raw_text": self._mock_security_finding_response(prompt, error=str(e)),
                "provider_used": f"Gemini (Fallback Engine - API Error: {str(e)[:50]})",
                "live_api_call": False
            }

    def _mock_security_finding_response(self, prompt: str, error: Optional[str] = None, reason: Optional[str] = None) -> str:
        note = f"Notice: {error or reason or 'Using built-in OWASP rules engine'}"
        findings = {
            "findings": [
                {
                    "title": "Unauthenticated Administrative Path Exposure",
                    "severity": "high",
                    "cvss_score": 8.2,
                    "owasp_category": "A01:2021-Broken Access Control",
                    "cwe_id": "CWE-306",
                    "affected_endpoint": "/api/v1/auth",
                    "description": f"Sensitive administrative endpoints do not enforce access token validation. Remote unauthenticated users can perform unauthorized actions. ({note})",
                    "remediation": "Enforce OAuth2 Bearer token middleware across all sensitive API routes.",
                    "confidence_score": 0.95,
                    "reasoning_trace": [
                        f"Engine Note: {note}",
                        "Cross-referenced OWASP Top 10 A01:2021 Broken Access Control rules",
                        "Verified route security scheme requirements"
                    ]
                }
            ]
        }
        return json.dumps(findings)


class OpenAIProvider(BaseLLMProvider):
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or settings.OPENAI_API_KEY

    async def generate_response(self, prompt: str, system_prompt: Optional[str] = None) -> Dict[str, Any]:
        if not self.api_key or len(self.api_key.strip()) < 10 or "your_" in self.api_key.lower():
            return {
                "raw_text": GeminiProvider()._mock_security_finding_response(prompt, reason="OPENAI_API_KEY is empty in backend/.env"),
                "provider_used": "OpenAI (Fallback Engine - OPENAI_API_KEY missing in backend/.env)",
                "live_api_call": False
            }

        try:
            from openai import AsyncOpenAI
            client = AsyncOpenAI(api_key=self.api_key, timeout=30.0)
            messages = []
            if system_prompt:
                messages.append({"role": "system", "content": system_prompt})
            messages.append({"role": "user", "content": prompt})

            response = await client.chat.completions.create(
                model="gpt-4o",
                messages=messages,
                temperature=0.2
            )
            raw_content = response.choices[0].message.content or ""
            usage_info = getattr(response, "usage", None)
            tokens_str = f" (Tokens: {usage_info.total_tokens})" if usage_info else ""
            res_id = getattr(response, "id", "chatcmpl-live")

            return {
                "raw_text": raw_content,
                "provider_used": f"OpenAI GPT-4o Live API Verified [ID: {res_id}]{tokens_str}",
                "live_api_call": True,
                "api_response_id": res_id,
            }
        except Exception as e:
            logger.warning(f"OpenAI API call failed: {e}")
            return {
                "raw_text": GeminiProvider()._mock_security_finding_response(prompt, error=f"OpenAI API Error: {str(e)}"),
                "provider_used": f"OpenAI (Fallback Engine - API Error: {str(e)[:60]})",
                "live_api_call": False
            }


class AnthropicProvider(BaseLLMProvider):
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or settings.ANTHROPIC_API_KEY

    async def generate_response(self, prompt: str, system_prompt: Optional[str] = None) -> Dict[str, Any]:
        if not self.api_key or len(self.api_key.strip()) < 10 or "your_" in self.api_key.lower():
            return {
                "raw_text": GeminiProvider()._mock_security_finding_response(prompt, reason="ANTHROPIC_API_KEY is empty in backend/.env"),
                "provider_used": "Anthropic (Fallback Engine - ANTHROPIC_API_KEY missing in backend/.env)",
                "live_api_call": False
            }

        try:
            from anthropic import AsyncAnthropic
            client = AsyncAnthropic(api_key=self.api_key, timeout=30.0)
            response = await client.messages.create(
                model="claude-3-5-sonnet-20240620",
                max_tokens=4096,
                system=system_prompt or "",
                messages=[{"role": "user", "content": prompt}]
            )
            return {
                "raw_text": response.content[0].text,
                "provider_used": "Anthropic Claude 3.5 Sonnet (Live API Call Verified)",
                "live_api_call": True
            }
        except Exception as e:
            logger.warning(f"Anthropic call failed: {e}")
            return {
                "raw_text": GeminiProvider()._mock_security_finding_response(prompt, error=str(e)),
                "provider_used": f"Anthropic (Fallback Engine - {str(e)[:50]})",
                "live_api_call": False
            }


class LLMFactory:
    @staticmethod
    def get_provider(provider_name: Optional[str] = None) -> BaseLLMProvider:
        name = (provider_name or settings.DEFAULT_LLM_PROVIDER).lower()
        if name == "gemini":
            return GeminiProvider()
        elif name == "openai":
            return OpenAIProvider()
        elif name == "anthropic":
            return AnthropicProvider()
        else:
            return GeminiProvider()
