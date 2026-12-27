# ShroudKey interface review

Run `bun run build:playground` followed by `python3 docs/ui/smoke.py` from the repo root with Playwright and Chromium installed. Set `CHROME_BIN` to use a local headless shell. The smoke check uses an isolated workspace and writes the captures listed in [evidence.json](evidence.json).

## Visual audit

These are design review scores out of 10. The references point to the implemented choices and adjustments.

| Dimension | Score | Observation | Reference |
| --- | ---: | --- | --- |
| Color | 9 | Mint signals action and approval, coral indicates a block. Text identifies each outcome. | apps/studio/styles.css:18 |
| Typography | 9 | Local Space Grotesk headings, Inter labels and JetBrains Mono values separate names from data. | apps/playground/public/styles.css:1 |
| Spacing | 9 | Lab padding drops on phones and preserves room for the active payload. | apps/playground/public/styles.css:573 |
| Consistency | 9 | Buttons, dialogs, dividers and inputs share visual states. Each static distribution includes its own base rules. | apps/studio/styles.css:282 |
| Responsive layout | 9 | The fourth learn action now makes a balanced two-column control group on phones. | apps/studio/styles.css:789 |
| Dark and light themes | 9 | The light palette uses deep green foregrounds and restores contrast for selected encodings. | apps/playground/public/styles.css:38 |
| Motion | 9 | Circuit pulses run once. Reduced motion removes animation and transitions. | apps/playground/public/styles.css:436 |
| Accessibility | 8 | Visible keyboard focus, native disclosures and dialogs, expanded mobile controls. Screen reader testing remains open. | apps/studio/styles.css:218 |
| Density | 9 | Compact time histograms and expandable flight rows keep hashes and metadata available. | apps/studio/styles.css:552 |
| Finish | 9 | Empty states, parse messages, reconnect feedback and preserved drafts cover interrupted workflows. | apps/studio/studio.js:415 |
