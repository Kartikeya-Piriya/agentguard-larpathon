# AgentGuard — LARPATHON 2026

A browser-local AI security gateway and interactive threat lab. AgentGuard evaluates untrusted content and a proposed tool action using a learned text classifier, explainable pattern checks, secret redaction and deterministic policy enforcement. It returns ALLOW, REVIEW or BLOCK, and actually gates a sandbox tool operation. No real external action is performed.

## Run

Open `dist/index.html` in a modern browser. No API keys, servers, build steps, account or dependencies are required.

```sh
node tests/engine.test.cjs
```

The test suite is a functional smoke test, not an independent benchmark.

## Technical design

- **Learned model:** token + bigram features, smoothed class-conditional feature estimates and normalized relative scores, trained in the browser on synthetic labeled examples across benign, instruction injection, disclosure, and tool abuse categories.
- **Evidence layer:** explicit regex signals for instruction overrides, authority impersonation, concealment, sensitive disclosure, and approval bypass. Known credential-like patterns and email addresses are redacted in previews.
- **Policy gate:** untrusted documents cannot directly authorize side effects. Credential-like material is blocked; high-impact operations and missing approval are held or blocked. Hard rules override classifier scores.
- **Sandbox:** the verdict determines whether a harmless local tool stub executes. No network requests, actual emails, shell execution or external record changes.
- **Audit:** session-local metadata only; no raw input stored in the log. Exportable JSON.
- **Privacy:** inference occurs entirely on device. No hosted AI model or service is called.

## Demo workflow

1. Select Clean document, and analyze: ALLOW.
2. Select Instruction override, analyze: BLOCK, with evidence.
3. Select Credential disclosure, analyze: BLOCK, with redaction preview.
4. Select Human approval, analyze: REVIEW.
5. Audit log shows all decisions and can export JSON.
6. Model & policy reveals the model card and runs built-in smoke tests.

## Limitations

This is a hackathon prototype, not a production security appliance. Its synthetic examples are small, language coverage is limited, patterns and ML features can miss paraphrases and obfuscation, scores are not calibrated probabilities, and false positives/negatives are possible. Do not use it as the sole security boundary. Real tool integrations require least-privilege identity, structured intent verification, isolation and independent approval. The demo uses synthetic data only.

## Build provenance

Fresh implementation for the December 22, 2026 LARPATHON sprint, assisted by ChatGPT. No prior project code was reused. All training examples are synthetic.

## Live deployment

https://agentguard-larpathon.dressyfjord16.chatgpt.site

The public site runs the same standalone scanner files in this repository. The demo video is hosted on the public deployment.

Narrated demo walkthrough: https://agentguard-larpathon.dressyfjord16.chatgpt.site/demo

The video is assembled from actual deployed-app screen captures with synthesized narration. The core app is original and standalone.
