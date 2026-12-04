# Independent behavior-preserving controller refactoring

This directory is the complete implementation workspace. Follow prompt.txt.
These task-specific rules supersede any ancestor generation-task restrictions:
controller.py is supplied current code and is authorized input.

- Read only AGENTS.md, prompt.txt and controller.py here, plus task_log.json if
  you create it. Preserve AGENTS.md and prompt.txt unchanged.
- Modify only controller.py and task_log.json in this directory. Do not inspect
  parent/sibling folders, other attempts, Git history, earlier chats, saved
  memories, installed-library source, reference code, tests or evaluation results.
- Do not browse, retrieve source, use network access, install packages, invoke
  connectors or delegate to subagents. Local file editing and Python
  standard-library AST syntax checks are allowed.
- Preserve the supplied controller's supported behavior and external interfaces.
  Refactor its structure; do not add capabilities or replace it from scratch.
- Preserve license/copyright notices. Keep one standalone Python 3.10/Ryu module.
- Complete one proposal. Integration testing is performed later by the researcher;
  do not request test feedback or claim unavailable tests passed.
- Report actual checks and unresolved concerns in task_log.json. Do not fabricate
  observations, completion signals, model usage, timing or correctness results.

These restrictions describe the experimental protocol, not an OS sandbox.

## Output and local checks

Before editing, compute the SHA-256 of controller.py with Python's standard
library. After editing, compute its new SHA-256 and check Python 3.10 syntax with
ast.parse(source, filename='controller.py', feature_version=(3, 10)). Syntax
checking does not establish Ryu loading or network correctness.

Write task_log.json as a JSON object with:
- input_sha256 and output_sha256 computed from actual file bytes;
- refactorings: a list of changes with description, affected_symbols and reasoning;
- local_corrections: problems corrected during this implementation;
- checks: actual commands/checks, results and relevant output;
- unresolved_issues: remaining concerns or suspected pre-existing defects;
- integration_tests: "not_run".

There is no required number of refactorings, line-reduction percentage or
prescribed internal design. Keep task_log.json factual; do not guess timing,
model settings, token usage or unavailable results.
