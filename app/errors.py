"""Safe workflow failures; no provider messages or repository content."""


class WorkflowError(RuntimeError):
    def __init__(self, code: str):
        allowed = {"scanner_stage_failed", "triage_stage_failed", "fixer_stage_failed",
                   "reviewer_stage_failed", "workflow_unavailable", "workflow_state_invalid"}
        self.code = code if code in allowed else "workflow_state_invalid"
        super().__init__(self.code)
