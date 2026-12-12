# API

```ts
import { scanFiles, formatMarkdown, formatTable } from 'apexreach/browser';
const report = scanFiles([{ path: 'classes/A.cls', content }, { path: 'classes/A.cls-meta.xml', content: meta }], { entry: ['invocable'], agentType: 'service' });
```

Files are `{ path, content }`. Recognised names: `*.cls`, `*.cls-meta.xml`, `*.genAiFunction-meta.xml`, `*.genAiPlugin-meta.xml`, `*.genAiPlannerBundle-meta.xml`, `*.bot-meta.xml`, `*.flow-meta.xml`, `*.genAiPromptTemplate-meta.xml`, `*.agent`, `*.aiAuthoringBundle-meta.xml`, `*.aiAgentDefinition-meta.xml`.

`Report` has `coverage` (exists, parsed, failed counts), `entries`, `unresolvedEntries`, `findings` (ranked), `warnings`, `limits`. Exit codes of the CLI: 0 ok, 1 a finding at or above `--fail-on`, 2 bad input.
