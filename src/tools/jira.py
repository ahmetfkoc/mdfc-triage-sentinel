"""
Jira Integration Manager for MDFC Triage Sentinel.

Provides methods for creating and managing Jira tickets for
security findings with retry logic and error handling.
"""
import hashlib
import logging
import os
import re
from typing import Any, Dict, List, Optional

import requests
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

logger = logging.getLogger(__name__)


class JiraManager:
    """
    Manager class for Jira operations.

    Handles ticket creation, searching, and status updates with
    built-in retry logic for transient failures.
    """

    def __init__(self) -> None:
        """Initialize Jira client with credentials from environment."""
        self.server = os.getenv("JIRA_SERVER", "")
        self.username = os.getenv("JIRA_EMAIL") or os.getenv("JIRA_USERNAME", "")
        self.api_token = os.getenv("JIRA_API_TOKEN", "")
        self.project_key = os.getenv("JIRA_PROJECT_KEY", "SEC")

        # JIRA_API_ENDPOINT already includes /rest/api/3 (Atlassian cloud sandbox format).
        # Fall back to JIRA_SERVER + /rest/api/3 for self-hosted instances.
        _endpoint = os.getenv("JIRA_API_ENDPOINT", "")
        if _endpoint:
            self.api_base = _endpoint.rstrip("/")
        elif self.server:
            self.api_base = self.server.rstrip("/") + "/rest/api/3"
        else:
            self.api_base = ""

        if not all([self.api_base, self.username, self.api_token]):
            logger.warning("Jira credentials not fully configured")

    @property
    def _auth(self) -> tuple:
        """Get basic auth tuple."""
        return (self.username, self.api_token)
    
    @property
    def _headers(self) -> dict:
        """Get default headers."""
        return {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    @staticmethod
    def compute_dedup_hash(project: str, component: str, version: str) -> str:
        """Compute a deduplication hash."""
        raw = f"{project}:{component}:{version}".lower()
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    @staticmethod
    def _convert_wiki_to_adf(wiki_text: str) -> Dict[str, Any]:
        """
        Convert Jira wiki markup to Atlassian Document Format (ADF).
        Supports: h1-h6, {code}, tables, lists (*, #), and basic formatting.
        """
        content: List[Dict[str, Any]] = []
        lines = wiki_text.strip().split('\n')
        i = 0
        
        while i < len(lines):
            line = lines[i]
            stripped = line.strip()
            
            if not stripped:
                i += 1
                continue
            
            # Headers h1. to h6.
            header_match = re.match(r'^h([1-6])\.\s+(.*)', stripped)
            if header_match:
                level = int(header_match.group(1))
                text = header_match.group(2)
                content.append({
                    "type": "heading",
                    "attrs": {"level": level},
                    "content": [{"type": "text", "text": text}]
                })
                i += 1
                continue
            
            # Code Block {code...}
            if stripped.startswith('{code'):
                code_content = []
                lang = None
                if ':' in stripped and '}' in stripped:
                    try:
                        lang = stripped.split(':')[1].split('}')[0]
                    except Exception:
                        pass
                
                i += 1
                while i < len(lines) and not lines[i].strip().startswith('{code}'):
                    code_content.append(lines[i])
                    i += 1
                i += 1
                
                block_attrs = {"language": lang} if lang else {}
                content.append({
                    "type": "codeBlock",
                    "attrs": block_attrs,
                    "content": [{"type": "text", "text": '\n'.join(code_content)}]
                })
                continue
            
            # Lists
            if stripped.startswith('# ') or stripped.startswith('* '):
                list_type = "orderedList" if stripped.startswith('# ') else "bulletList"
                marker = stripped[0]
                list_items = []
                
                while i < len(lines) and lines[i].strip().startswith(f"{marker} "):
                    item_text = lines[i].strip()[2:].strip()
                    list_items.append({
                        "type": "listItem",
                        "content": [{
                            "type": "paragraph",
                            "content": [{"type": "text", "text": item_text}]
                        }]
                    })
                    i += 1
                
                content.append({
                    "type": list_type,
                    "content": list_items
                })
                continue
            
            # Tables ||...|| or |...|
            if stripped.startswith('||') or stripped.startswith('|'):
                table_rows = []
                while i < len(lines) and (lines[i].strip().startswith('||') or lines[i].strip().startswith('|')):
                    row_line = lines[i].strip()
                    is_header = row_line.startswith('||')
                    delimiter = '||' if is_header else '|'
                    
                    inner = row_line
                    if inner.startswith(delimiter):
                        inner = inner[len(delimiter):]
                    if inner.endswith(delimiter):
                        inner = inner[:-len(delimiter)]
                    
                    cell_texts = [c.strip() for c in inner.split(delimiter)]
                    row_cells = []
                    for text in cell_texts:
                        cell_type = "tableHeader" if is_header else "tableCell"
                        row_cells.append({
                            "type": cell_type,
                            "content": [{
                                "type": "paragraph",
                                "content": [{"type": "text", "text": text}]
                            }]
                        })
                    
                    table_rows.append({"type": "tableRow", "content": row_cells})
                    i += 1
                
                content.append({"type": "table", "content": table_rows})
                continue
            
            # Rule
            if stripped == '----':
                content.append({"type": "rule"})
                i += 1
                continue
            
            # Paragraph
            content.append({
                "type": "paragraph",
                "content": [{"type": "text", "text": stripped}]
            })
            i += 1
        
        return {
            "type": "doc",
            "version": 1,
            "content": content
        }

    @retry(
        retry=retry_if_exception_type(requests.RequestException),
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
    )
    def search_issue(
        self,
        project: str,
        label: Optional[str] = None,
        summary_contains: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Search for existing Jira issues to prevent duplicates.

        Args:
            project: Jira project key.
            label: Label to search for.
            summary_contains: Text that should be in summary.

        Returns:
            Dict with issue details if found, None otherwise.
        """
        jql_parts = [f'project = "{project}"']
        
        if label:
            jql_parts.append(f'labels = "{label}"')
        if summary_contains:
            jql_parts.append(f'summary ~ "{summary_contains}"')
        
        jql = " AND ".join(jql_parts)
        logger.debug(f"Searching Jira with JQL: {jql}")
        
        try:
            url = f"{self.api_base}/search/jql"
            payload = {
                "jql": jql,
                "maxResults": 1,
                "fields": ["key", "status", "summary"],
            }
            response = requests.post(
                url,
                auth=self._auth,
                headers=self._headers,
                json=payload,
                timeout=30,
            )
            response.raise_for_status()

            issues = response.json().get("issues", [])

            if issues:
                issue = issues[0]
                issue_key = issue.get("key") or issue.get("id")
                fields = issue.get("fields") or {}
                return {
                    "key": issue_key,
                    "status": fields.get("status", {}).get("name", "Unknown"),
                    "summary": fields.get("summary", ""),
                }
                
        except requests.RequestException as e:
            logger.error(f"Jira search failed: {e}")
            raise
        
        return None

    @retry(
        retry=retry_if_exception_type(requests.RequestException),
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
    )
    def create_issue(
        self,
        summary: str,
        description: str,
        priority: str = "Medium",
        labels: Optional[List[str]] = None,
        issue_type: str = "Security Vulnerability",
        project_key: Optional[str] = None,
        assignee_account_id: Optional[str] = None,
        _adf_override: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Create a new Jira issue using REST API v3 format.

        Args:
            summary: Issue summary/title.
            description: Detailed description in Jira wiki markup.
            priority: Priority level (Highest, High, Medium, Low).
            labels: List of labels to apply.
            issue_type: Jira issue type.
            project_key: Override project key.

        Returns:
            Dict with created issue key and URL.
        """
        if not self.api_base:
            logger.warning("Jira not configured, skipping ticket creation")
            return {"error": "Jira not configured", "key": "N/A"}
        
        # Use provided ADF directly, or convert wiki markup
        adf_description = _adf_override if _adf_override is not None else self._convert_wiki_to_adf(description)
        
        target_project = project_key or self.project_key

        fields: Dict[str, Any] = {
            "project": {"key": target_project},
            "summary": summary[:255],  # Jira limit
            "description": adf_description,
            "issuetype": {"name": issue_type},
        }

        if labels:
            fields["labels"] = labels

        if assignee_account_id:
            fields["assignee"] = {"accountId": assignee_account_id}

        payload = {"fields": fields}

        logger.info(f"Creating Jira issue: {summary[:50]}...")

        try:
            url = f"{self.api_base}/issue"
            
            response = requests.post(
                url,
                auth=self._auth,
                headers=self._headers,
                json=payload,
                timeout=30,
            )
            
            if response.status_code == 201:
                result = response.json()
                issue_key = result.get("key")
                # Derive browse URL: strip /rest/api/3 suffix if present
                browse_base = self.server or re.sub(r"/rest/api/\d+$", "", self.api_base)
                issue_url = f"{browse_base}/browse/{issue_key}"
                
                logger.info(f"Created Jira issue: {issue_key}")
                
                # Set priority (separate call for cloud)
                if priority:
                    self._set_priority(issue_key, priority)
                
                return {
                    "key": issue_key,
                    "url": issue_url,
                    "status": "Open",
                }
            else:
                error_msg = response.text
                logger.error(f"Failed to create Jira issue: {error_msg}")
                return {"error": error_msg, "key": "N/A"}
                
        except requests.RequestException as e:
            logger.error(f"Request failed: {e}")
            raise

    def _set_priority(self, issue_key: str, priority: str) -> bool:
        """Set issue priority via separate API call."""
        priority_map = {
            "Highest": "1",
            "High": "2",
            "Medium": "3",
            "Low": "4",
            "Lowest": "5",
        }
        priority_id = priority_map.get(priority, "3")
        
        try:
            url = f"{self.api_base}/issue/{issue_key}"
            payload = {"fields": {"priority": {"id": priority_id}}}
            
            response = requests.put(
                url,
                auth=self._auth,
                headers=self._headers,
                json=payload,
                timeout=30,
            )
            
            return response.status_code == 204
            
        except Exception as e:
            logger.warning(f"Failed to set priority for {issue_key}: {e}")
            return False

    def get_account_id(self, email: str) -> Optional[str]:
        """
        Resolve a user email to a Jira accountId.

        Args:
            email: User email address.

        Returns:
            accountId string if found, None otherwise.
        """
        try:
            url = f"{self.api_base}/user/search"
            response = requests.get(
                url,
                auth=self._auth,
                headers=self._headers,
                params={"query": email},
                timeout=30,
            )
            response.raise_for_status()
            users = response.json()
            if users:
                return users[0].get("accountId")
        except Exception as e:
            logger.warning(f"Could not resolve accountId for {email}: {e}")
        return None

    def search_issue_by_label(self, label: str, project: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """
        Search for an existing issue by exact label match.

        Args:
            label: Exact label string (e.g. 'AttackPath: some-id').
            project: Project key to scope the search (defaults to self.project_key).

        Returns:
            Dict with key, url, status if found, None otherwise.
        """
        target_project = project or self.project_key
        # Labels with spaces/colons must be quoted in JQL
        jql = f'project = "{target_project}" AND labels = "{label}"'
        logger.debug(f"Searching for existing ticket: {jql}")

        try:
            url = f"{self.api_base}/search/jql"
            # POST with JSON body — Atlassian Cloud /search/jql ignores fields as query params
            payload = {
                "jql": jql,
                "maxResults": 1,
                "fields": ["key", "status", "summary"],
            }
            response = requests.post(
                url,
                auth=self._auth,
                headers=self._headers,
                json=payload,
                timeout=30,
            )
            response.raise_for_status()
            issues = response.json().get("issues", [])
            if issues:
                issue = issues[0]
                issue_key = issue.get("key") or issue.get("id")
                browse_base = self.server or re.sub(r"/rest/api/\d+$", "", self.api_base)
                return {
                    "key": issue_key,
                    "url": f"{browse_base}/browse/{issue_key}",
                    "status": (issue.get("fields") or {}).get("status", {}).get("name", "Unknown"),
                }
        except requests.RequestException as e:
            logger.error(f"Jira label search failed: {e}")

        return None

    def add_comment(self, issue_key: str, comment: str) -> bool:
        """Add a comment to an existing issue."""
        try:
            url = f"{self.api_base}/issue/{issue_key}/comment"
            payload = {
                "body": {
                    "type": "doc",
                    "version": 1,
                    "content": [{
                        "type": "paragraph",
                        "content": [{"type": "text", "text": comment}]
                    }]
                }
            }
            
            response = requests.post(
                url,
                auth=self._auth,
                headers=self._headers,
                json=payload,
                timeout=30,
            )
            
            return response.status_code == 201
            
        except Exception as e:
            logger.error(f"Failed to add comment: {e}")
            return False
