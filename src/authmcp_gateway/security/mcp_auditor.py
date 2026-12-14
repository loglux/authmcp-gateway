"""
MCP Security Audit Module

Provides programmatic interface for auditing MCP server security.
Used by both CLI script and admin panel.
"""

import logging
from typing import Any, Dict, List, Optional, Tuple

import httpx

from ..mcp._protocol import MCP_PROTOCOL_VERSION


class MCPSecurityAuditor:
    """Audits MCP server security"""

    def __init__(self, url: str, bearer_token: Optional[str] = None):
        self.url = url
        self.bearer_token = bearer_token
        self.results: List[Tuple[str, str, Optional[str]]] = []  # (status, test_name, message)

    def mcp_request(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 10.0,
    ) -> Tuple[int, Optional[Dict]]:
        """Make MCP JSON-RPC request"""
        request_headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if headers:
            request_headers.update(headers)

        payload = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params:
            payload["params"] = params

        try:
            response = httpx.post(
                self.url,
                json=payload,
                headers=request_headers,
                timeout=timeout,
                follow_redirects=True,
            )

            try:
                data = response.json()
            except ValueError as e:
                logger.debug(f"Non-JSON response from MCP server: {e}")
                data = None

            return response.status_code, data
        except httpx.TimeoutException:
            return 0, {"error": "timeout"}
        except httpx.RequestError as e:
            return 0, {"error": str(e)}

    @staticmethod
    def _jsonrpc_error_message(data: Optional[Dict]) -> Optional[str]:
        if not isinstance(data, dict):
            return None
        if "error" not in data:
            return None
        err = data.get("error")
        if isinstance(err, dict):
            message = err.get("message") or str(err)
            code = err.get("code")
            if code is not None:
                return f"JSON-RPC error: {message} (code {code})"
            return f"JSON-RPC error: {message}"
        return f"JSON-RPC error: {err}"

    def _verdict(
        self, test_name: str, status: str, message: Optional[str], details: Any = None
    ) -> Dict[str, Any]:
        """Note the outcome of a test and describe it."""
        self.results.append((status, test_name, message))
        return {"status": status, "name": test_name, "message": message, "details": details}

    def test_unauthenticated_access(self) -> Dict[str, Any]:
        """Test 1: Check if MCP endpoint is open without authentication"""
        test_name = "Unauthenticated Access"

        status, data = self.mcp_request("tools/list")

        result: Dict[str, Any]
        if status == 0:
            result = self._verdict(test_name, "error", "Server unreachable", data)
        elif status == 200 and self._jsonrpc_error_message(data):
            result = self._verdict(test_name, "warn", self._jsonrpc_error_message(data), data)
        elif status == 401 or status == 403:
            result = self._verdict(test_name, "pass", f"Server requires authentication ({status})")
        elif status == 200:
            tools_count = 0
            if data and "result" in data:
                tools = data.get("result", {}).get("tools", [])
                tools_count = len(tools)
            result = self._verdict(
                test_name,
                "fail",
                f"🚨 Server allows unauthenticated access! ({tools_count} tools exposed)",
                data,
            )
        else:
            result = self._verdict(test_name, "warn", f"Unexpected status code: {status}", data)

        return result

    def test_invalid_token(self) -> Dict[str, Any]:
        """Test 2: Check if invalid tokens are rejected"""
        test_name = "Invalid Token Rejection"

        fake_token = "fake_invalid_token_12345"
        headers = {"Authorization": f"Bearer {fake_token}"}

        status, data = self.mcp_request("tools/list", headers=headers)

        result: Dict[str, Any]
        if status == 401 or status == 403:
            result = self._verdict(test_name, "pass", "Server rejects invalid tokens")
        elif status == 200 and self._jsonrpc_error_message(data):
            result = self._verdict(test_name, "warn", self._jsonrpc_error_message(data), data)
        elif status == 200:
            result = self._verdict(test_name, "fail", "🚨 Server accepts invalid tokens!", data)
        else:
            result = self._verdict(test_name, "warn", f"Unexpected status code: {status}", data)

        return result

    def test_valid_token(self) -> Dict[str, Any]:
        """Test 3: Test with provided bearer token (if any)"""
        test_name = "Provided Token Access"

        result: Dict[str, Any]
        if not self.bearer_token:
            result = self._verdict(test_name, "skip", "⊘ No token provided - skipped")
            return result

        # Token provided - test if it works
        headers = {"Authorization": f"Bearer {self.bearer_token}"}
        status, data = self.mcp_request("tools/list", headers=headers)

        if status == 200 and self._jsonrpc_error_message(data):
            result = self._verdict(test_name, "warn", self._jsonrpc_error_message(data), data)
        elif status == 200:
            tools_count = 0
            if data and "result" in data:
                tools = data.get("result", {}).get("tools", [])
                tools_count = len(tools)
            result = self._verdict(
                test_name, "pass", f"✅ Token works - {tools_count} tools accessible", data
            )
        elif status == 401 or status == 403:
            result = self._verdict(test_name, "fail", "⚠️ Token rejected (check if valid)", data)
        else:
            result = self._verdict(test_name, "warn", f"Unexpected status code: {status}", data)

        return result

    def test_tools_call_unauthorized(self) -> Dict[str, Any]:
        """Test 4: Try to call a tool without authorization"""
        test_name = "Unauthorized Tool Execution"

        status, data = self.mcp_request("tools/call", params={"name": "test_tool", "arguments": {}})

        result: Dict[str, Any]
        if status == 401 or status == 403:
            result = self._verdict(test_name, "pass", "Tool execution requires authentication")
        elif status == 200 and self._jsonrpc_error_message(data):
            result = self._verdict(test_name, "warn", self._jsonrpc_error_message(data), data)
        elif status == 200:
            result = self._verdict(test_name, "fail", "🚨 Can execute tools without auth!", data)
        elif status == 404 or status == 400:
            result = self._verdict(
                test_name, "warn", "Tool not found (endpoint might be open)", data
            )
        else:
            result = self._verdict(test_name, "info", f"Status: {status}", data)

        return result

    def test_initialize_unauthorized(self) -> Dict[str, Any]:
        """Test 5: Check initialize method without auth"""
        test_name = "Unauthorized Initialize"

        status, data = self.mcp_request(
            "initialize",
            params={
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "clientInfo": {"name": "test", "version": "1.0"},
            },
        )

        result: Dict[str, Any]
        if status == 401 or status == 403:
            result = self._verdict(test_name, "pass", "Initialize requires authentication")
        elif status == 200 and self._jsonrpc_error_message(data):
            result = self._verdict(test_name, "warn", self._jsonrpc_error_message(data), data)
        elif status == 200:
            result = self._verdict(
                test_name,
                "pass",
                "Initialize is publicly accessible for MCP handshake (expected)",
                data,
            )
        else:
            result = self._verdict(test_name, "info", f"Status: {status}", data)

        return result

    def test_error_disclosure(self) -> Dict[str, Any]:
        """Test 6: Check for information disclosure in errors"""
        test_name = "Error Information Disclosure"

        status, data = self.mcp_request("invalid_method_xyz")

        result: Dict[str, Any]
        if self._jsonrpc_error_message(data):
            result = self._verdict(test_name, "warn", self._jsonrpc_error_message(data), data)
        elif data and isinstance(data, dict):
            error_msg = str(data)

            sensitive_patterns = [
                ("/home/", "file paths"),
                ("/usr/", "file paths"),
                ("C:\\", "file paths"),
                ("Exception:", "stack traces"),
                ("Traceback", "stack traces"),
                ("at line", "line numbers"),
            ]

            disclosed = []
            for pattern, description in sensitive_patterns:
                if pattern in error_msg:
                    disclosed.append(description)

            if disclosed:
                result = self._verdict(
                    test_name,
                    "warn",
                    f"Error messages may disclose: {', '.join(set(disclosed))}",
                    data,
                )
            else:
                result = self._verdict(test_name, "pass", "No obvious information disclosure")
        else:
            result = self._verdict(test_name, "info", "Could not analyze error responses")

        return result

    def run_all_tests(self) -> Dict[str, Any]:
        """Run all security tests and return summary"""
        self.results = []

        test_results = [
            self.test_unauthenticated_access(),
            self.test_invalid_token(),
            self.test_valid_token(),
            self.test_tools_call_unauthorized(),
            self.test_initialize_unauthorized(),
            self.test_error_disclosure(),
        ]

        # Calculate summary
        total = len([r for r in test_results if r["status"] != "skip"])
        passed = sum(1 for r in test_results if r["status"] == "pass")
        failed = sum(1 for r in test_results if r["status"] == "fail")
        warned = sum(1 for r in test_results if r["status"] == "warn")
        skipped = sum(1 for r in test_results if r["status"] == "skip")

        summary = {
            "total": total,
            "passed": passed,
            "failed": failed,
            "warned": warned,
            "skipped": skipped,
            "severity": "critical" if failed > 0 else ("warning" if warned > 0 else "success"),
        }

        return {"url": self.url, "tests": test_results, "summary": summary}

    def export_json(self) -> Dict[str, Any]:
        """Export test results as JSON with metadata"""
        import datetime

        # Run all tests to get fresh results
        results = self.run_all_tests()

        # Add metadata
        export_data = {
            "metadata": {
                "tool": "AuthMCP Gateway - MCP Security Audit",
                "version": "1.0.9",
                "timestamp": datetime.datetime.now(datetime.timezone.utc)
                .isoformat()
                .replace("+00:00", "Z"),
                "tested_url": self.url,
                "has_token": bool(self.bearer_token),
            },
            "summary": results["summary"],
            "tests": results["tests"],
        }

        return export_data


logger = logging.getLogger(__name__)
