# AgentGuard: Trust the agent. Verify the input.

## Inspiration
AI agents increasingly read email, webpages and documents, then invoke tools. Those sources can contain instructions intended to hijack the agent or make it disclose private data. A useful agent needs a trust boundary before execution.

## What it does
AgentGuard inspects pasted content and the proposed tool action, provides an explainable ALLOW / REVIEW / BLOCK decision, redacts credential-like content, and enforces that verdict in a harmless sandbox. An audit log captures decisions and can export JSON.

## How we built it
A browser-local learned text classifier estimates four security categories from tokens and bigrams using synthetic labeled examples. Pattern checks provide concrete evidence. A deterministic policy gate applies least-privilege rules for trust sources, credentials, and approval. The UI is HTML/CSS/JavaScript; no third-party model API or API key is required. The tool calls are sandboxed and do not produce external side effects.

## Challenges
Separating a user's intent from instructions embedded in untrusted content, balancing model scores with deterministic guardrails, and making the decision evidence inspectable.

## Accomplishments
A working standalone prototype with live inference, risk scoring, redaction, actual sandbox gating, six interactive scenarios, a model card, built-in smoke tests and an audit export. No external backend or paid credentials are required.

## What's next
Independent evaluation datasets, multilingual and obfuscated input coverage, stronger semantic models, structured tool schemas, production connectors, and human approval workflows. The current experimental model is not a production defense.

Built during LARPATHON with AI-assisted development. No recycled codebase.
