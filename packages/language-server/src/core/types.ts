// Editor-agnostic primitive types. These are structurally compatible with the
// LSP protocol types (0-based line/character, UTF-16 code units), so the core
// can be used by any frontend without depending on an LSP library.

export interface Position {
  line: number;
  character: number;
}

export interface Range {
  start: Position;
  end: Position;
}

export const DiagnosticSeverity = {
  Error: 1,
  Warning: 2,
  Information: 3,
  Hint: 4,
} as const;
export type DiagnosticSeverity = (typeof DiagnosticSeverity)[keyof typeof DiagnosticSeverity];

export interface Diagnostic {
  range: Range;
  severity: DiagnosticSeverity;
  message: string;
  /** Stable identifier of the check that produced the diagnostic. */
  code: string;
  /** Marks unused code (rendered faded by most editors). */
  unnecessary?: boolean;
  /** Replacement candidates offered as quick fixes. */
  suggestions?: string[];
}

export function comparePositions(a: Position, b: Position): number {
  return a.line !== b.line ? a.line - b.line : a.character - b.character;
}

export function rangeContains(range: Range, pos: Position): boolean {
  return comparePositions(range.start, pos) <= 0 && comparePositions(pos, range.end) <= 0;
}
