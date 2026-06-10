"""
tools/schemas.py — OpenAI function-calling schemas sent to RockAI.

These descriptions ARE prompts: the model reads them to decide when and how
to call each tool. Keep them specific and example-rich.
"""

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "search_detections",
            "description": (
                "Full-text search across ESCU and internal detection repos. "
                "Use for queries like 'duo', 'okta mfa fatigue', 'kerberoasting'. "
                "Returns lightweight summaries; call get_detection for full SPL."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Keywords, e.g. 'duo authentication'"},
                    "mitre_id": {"type": "string", "description": "ATT&CK technique, e.g. 'T1078' or 'T1110.003'"},
                    "data_source": {"type": "string", "description": "Filter by data source, e.g. 'okta', 'windows event log'"},
                    "limit": {"type": "integer", "description": "Max results, default 15"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_detection",
            "description": (
                "Fetch one detection's full record: raw SPL, macros referenced, "
                "required datamodels, how_to_implement notes, known false positives, "
                "MITRE mappings. Always call this before adapting or running a detection."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "detection_id": {"type": "string", "description": "ID returned by search_detections"},
                },
                "required": ["detection_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_detections_for_technique",
            "description": "All detections mapped to a given MITRE ATT&CK technique ID.",
            "parameters": {
                "type": "object",
                "properties": {
                    "mitre_id": {"type": "string", "description": "e.g. 'T1556'"},
                },
                "required": ["mitre_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_search",
            "description": (
                "Execute SPL against Splunk. Server enforces: read-only role, "
                "time range capped at 7 days, results capped at 1000, destructive "
                "commands blocked. Start narrow (-1h, head 100) to validate the "
                "search compiles and fields resolve, then widen. Returns results, "
                "eventCount, scanCount, runDuration, and the search job sid."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "spl": {"type": "string", "description": "The SPL to run. Must begin with 'search', '| tstats', '| from', or another generating command."},
                    "earliest": {"type": "string", "description": "Splunk time modifier, default '-24h'"},
                    "latest": {"type": "string", "description": "Default 'now'"},
                    "max_results": {"type": "integer", "description": "Default 100, max 1000"},
                },
                "required": ["spl"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_job_performance",
            "description": (
                "Job-inspector stats for a completed search sid: runDuration, "
                "scanCount vs eventCount (high ratio = inefficient filtering), "
                "and cost breakdown. Use when evaluating detection performance."
            ),
            "parameters": {
                "type": "object",
                "properties": {"sid": {"type": "string"}},
                "required": ["sid"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_indexes",
            "description": "List indexes visible to the service account, with event counts.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_sourcetypes",
            "description": "List sourcetypes present in an index over the last 24h.",
            "parameters": {
                "type": "object",
                "properties": {"index": {"type": "string"}},
                "required": ["index"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_datamodel",
            "description": (
                "Check whether a CIM datamodel (e.g. 'Authentication', 'Endpoint') "
                "is accelerated. If not accelerated, tstats summariesonly searches "
                "return nothing — rewrite against raw indexes instead."
            ),
            "parameters": {
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "expand_macro",
            "description": (
                "Resolve a Splunk macro definition (e.g. 'security_content_ctime(2)'). "
                "Use when adapted SPL references a macro that may not exist in our "
                "environment — inline its definition or substitute per the manifest."
            ),
            "parameters": {
                "type": "object",
                "properties": {"macro_name": {"type": "string", "description": "Macro name without backticks"}},
                "required": ["macro_name"],
            },
        },
    },
]
