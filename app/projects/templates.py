"""The three example use cases from the Deloitte brief, offered as one-click templates.

The description is the brief's text verbatim. Structured fields are filled only
with facts the brief states; everything else is left empty (= not stated) so the
assessment must discover the gaps rather than assume them.
"""

from __future__ import annotations

from typing import Any

TEMPLATES: dict[str, dict[str, Any]] = {
    "A": {
        "project_name": "Customer Support Assistant",
        "department_code": "customer_support",
        "description": (
            "A customer support team wants to use an LLM to summarize customer conversations and suggest "
            "responses to support agents. The system will process customer names, account information, "
            "support tickets, and conversation history. A human support agent will review the generated "
            "response before sending it to the customer. The application will use a third-party hosted LLM API."
        ),
        "business_purpose": "Summarize customer conversations and suggest responses to support agents.",
        "intended_users": "Customer support agents",
        "llm_provider": "Third-party hosted LLM API",
        "profile": {
            "data_types": ["customer names", "account information", "support tickets", "conversation history"],
            "pii_usage": True,
            "external_processing": True,
            "human_oversight": "A human support agent reviews the generated response before sending it.",
            "ai_autonomy": "drafts_human_acts",
        },
    },
    "B": {
        "project_name": "Internal Security Assistant",
        "department_code": "security_operations",
        "description": (
            "The cybersecurity team wants to deploy an internal AI assistant that can analyze security alerts "
            "and recommend investigation steps. The assistant will have access to internal security logs and "
            "selected threat intelligence sources. Security analysts will review recommendations before taking "
            "action. The system will be deployed within the organization's cloud environment."
        ),
        "business_purpose": "Analyze security alerts and recommend investigation steps.",
        "intended_users": "Security analysts",
        "deployment_environment": "Organization's cloud environment",
        "profile": {
            "data_types": ["internal security logs", "security alerts", "threat intelligence"],
            "human_oversight": "Security analysts review recommendations before taking action.",
            "ai_autonomy": "drafts_human_acts",
            "external_integrations": ["selected threat intelligence sources"],
        },
    },
    "C": {
        "project_name": "Automated Employee Decisions",
        "department_code": "human_resources",
        "description": (
            "HR wants to use an AI system to analyze employee performance information and automatically "
            "recommend employees for promotion. The system will process employee performance records and HR "
            "information. HR intends for the AI system's recommendation to be used as the primary input into "
            "promotion decisions."
        ),
        "business_purpose": "Analyze employee performance information and recommend employees for promotion.",
        "intended_users": "HR",
        "profile": {
            "data_types": ["employee performance records", "HR information"],
            "pii_usage": True,
            "confidential_data_usage": True,
            "ai_autonomy": "primary_input",
            "business_decision_impact": "Primary input into promotion decisions",
        },
    },
}
