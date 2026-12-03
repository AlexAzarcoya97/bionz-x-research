export const meta = {
  name: "viewunified2-v2b",
  description: "Research the ILCE-6400 Movie REC layout and ACT_HLG references",
  phases: [{ title: "Triage" }, { title: "Trace" }],
  inputSchema: {
    type: "object",
    required: ["sourceCommit", "image", "imageSha256", "layoutAbi", "layoutStrings", "tags"],
    properties: {
      sourceCommit: { type: "string", minLength: 40, maxLength: 64 },
      image: { type: "string", minLength: 1 },
      imageSha256: { const: "1e2867b6bff2d4fd4d3b93bacf8c7da0b9a86f266b4ba1763230e33badb6e7f2" },
      layoutAbi: { type: "object" },
      layoutStrings: { type: "array" },
      tags: {
        type: "object",
        required: ["MovieRecView", "ACT_HLG"],
        properties: {
          MovieRecView: { type: "object" },
          ACT_HLG: { type: "object" },
        },
      },
    },
  },
};

const slices = [
  {
    id: "movie-rec-layout",
    question: "Find the Movie REC layout binding and determine whether a verified path uses the V2A panel-aspect selector at 0x2BF8EC or aspect flag at 0x2FB768.",
    candidates: {
      abi: args.layoutAbi,
      layoutStrings: args.layoutStrings,
      tag: args.tags.MovieRecView,
    },
  },
  {
    id: "act-hlg",
    question: "Verify code consumers of the ACT_HLG tag from known function entries. Distinguish tag consumption from any claim about HLG settings or runtime behavior.",
    candidates: args.tags.ACT_HLG,
  },
];

const source = JSON.stringify({
  commit: args.sourceCommit,
  image: args.image,
  sha256: args.imageSha256,
});
const workerRules = [
  "Work read-only on stock camera display behavior. Use the local library on this host.",
  "Keep the binary local. Report concise evidence, virtual addresses and commands.",
  "Leave tracked files, Git refs and GitHub untouched. Report any missing input as a blocker.",
].join("\n");

const results = await pipeline(
  slices,
  (slice) => agent([
    workerRules,
    "Triage this question using the deterministic receipt. Pick at most four candidate entry points.",
    "For each, explain what the receipt establishes and what the tracer needs to check.",
    slice.question,
    "Source: " + source,
    "Receipt: " + JSON.stringify(slice.candidates),
  ].join("\n"), {
    provider: "acp-omp",
    model: "odu-llm/qwen3-8-flash-next",
    reasoningLevel: "low",
    phase: "Triage",
    label: slice.id,
    schema: {
      type: "object",
      required: ["candidates", "limitations"],
      properties: {
        candidates: { type: "array", maxItems: 4, items: { type: "string" } },
        limitations: { type: "array", items: { type: "string" } },
      },
    },
  }),
  (triage, slice) => {
    if (!triage) return null;
    return agent([
      workerRules,
      "Verify the image SHA-256 and source commit before tracing. Use existing ELF and disassembly tools.",
      "Trace from a known function entry. For a direct call, record the call site, target and any veneer.",
      "For a tag or layout binding, record the instructions or relocation that establish the reference.",
      "Return an unresolved verdict if the evidence does not establish the answer. A bounded search cannot prove that a reference never occurs.",
      slice.question,
      "Source: " + source,
      "Receipt: " + JSON.stringify(slice.candidates),
      "Triage: " + JSON.stringify(triage),
    ].join("\n"), {
      provider: "acp-omp",
      model: "odu-llm/glm-5.3-w4a8",
      reasoningLevel: "high",
      phase: "Trace",
      label: slice.id,
      schema: {
        type: "object",
        required: ["verdict", "observations", "limitations"],
        properties: {
          verdict: { enum: ["supported", "unresolved", "blocked"] },
          observations: {
            type: "array",
            maxItems: 8,
            items: {
              type: "object",
              required: ["claim", "entry", "site", "target", "verificationCommand"],
              properties: {
                claim: { type: "string", minLength: 1 },
                entry: { type: "string", minLength: 1 },
                site: { type: "string", minLength: 1 },
                target: { type: "string", minLength: 1 },
                verificationCommand: { type: "string", minLength: 1 },
              },
            },
          },
          limitations: { type: "array", items: { type: "string" } },
        },
      },
    });
  },
);

return slices.map((slice, i) => {
  const trace = results[i];
  if (!trace) return { slice: slice.id, status: "worker-failed", trace: null };
  if (trace.verdict === "supported" && !trace.observations.length) {
    return { slice: slice.id, status: "missing-evidence", trace };
  }
  return { slice: slice.id, status: "reported", trace };
});
