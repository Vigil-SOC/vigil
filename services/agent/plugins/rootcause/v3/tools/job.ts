import type { ToolFailure } from "../../../../contracts/tool.js";

// What one search job gives back: its rows, its true counts, and Splunk's own warnings, which
// a model needs verbatim to fix a search; or, when the search did not run to an answer, the
// call's failure with its kind. Whatever runs the job (a Splunk connection, a recorded
// cassette) answers in this shape.
export type Row = Record<string, unknown>;

export interface Job {
  rows: Row[];
  events: number;
  results: number;
  failure?: ToolFailure; // set when the search failed: no rows, and the counts mean nothing
  warnings: string[];
  seconds: number;
}

export interface JobOpts {
  earliest: number; // epoch seconds
  latest: number;
  limit?: number;
  timeoutMs?: number;
}

export interface JobRunner {
  runJob(spl: string, o: JobOpts): Promise<Job>;
}
