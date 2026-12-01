import type { FileDiffPayload } from '../shared/types.ts';

export interface PatchEdit {
  oldText: string;
  newText: string;
  replaceAll?: boolean;
}

export function computeUnifiedDiff(
  filePath: string,
  beforeText: string,
  afterText: string,
  action: 'write' | 'patch'
): FileDiffPayload {
  const oldLines = beforeText === '' ? [] : beforeText.replace(/\r\n/g, '\n').split('\n');
  const newLines = afterText === '' ? [] : afterText.replace(/\r\n/g, '\n').split('\n');

  let prefix = 0;
  while (
    prefix < oldLines.length &&
    prefix < newLines.length &&
    oldLines[prefix] === newLines[prefix]
  ) {
    prefix++;
  }

  let oldSuffix = oldLines.length - 1;
  let newSuffix = newLines.length - 1;
  while (
    oldSuffix >= prefix &&
    newSuffix >= prefix &&
    oldLines[oldSuffix] === newLines[newSuffix]
  ) {
    oldSuffix--;
    newSuffix--;
  }

  const removed = oldLines.slice(prefix, oldSuffix + 1);
  const added = newLines.slice(prefix, newSuffix + 1);

  if (removed.length === 0 && added.length === 0) {
    return {
      path: filePath,
      action,
      unifiedDiff: `--- a/${filePath}\n+++ b/${filePath}\n(no changes)`,
      additions: 0,
      deletions: 0,
    };
  }

  const ctxStart = Math.max(0, prefix - 3);
  const ctxEndOld = Math.min(oldLines.length, oldSuffix + 4);
  const ctxBefore = oldLines.slice(ctxStart, prefix);
  const ctxAfter = oldLines.slice(oldSuffix + 1, ctxEndOld);

  const oldCount = ctxBefore.length + removed.length + ctxAfter.length;
  const newCount = ctxBefore.length + added.length + ctxAfter.length;

  const lines: string[] = [
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -${ctxStart + 1},${oldCount} +${ctxStart + 1},${newCount} @@`,
    ...ctxBefore.map((l) => ` ${l}`),
    ...removed.map((l) => `-${l}`),
    ...added.map((l) => `+${l}`),
    ...ctxAfter.map((l) => ` ${l}`),
  ];

  return {
    path: filePath,
    action,
    unifiedDiff: lines.join('\n'),
    additions: added.length,
    deletions: removed.length,
  };
}

export function applyPatchEdits(
  originalContent: string,
  edits: PatchEdit[]
): { content: string; appliedCount: number } {
  if (!Array.isArray(edits) || edits.length === 0) {
    throw new Error('edits must be a non-empty array of { oldText, newText } objects.');
  }

  // Normalize CRLF -> LF during matching so LLM-generated LF patches work seamlessly on Windows files,
  // then restore the original line-ending style when returning the patched content.
  const usesCrlf = originalContent.includes('\r\n');
  let working = originalContent.replace(/\r\n/g, '\n');
  let appliedCount = 0;

  for (let i = 0; i < edits.length; i++) {
    const edit = edits[i];
    if (typeof edit?.oldText !== 'string' || typeof edit?.newText !== 'string') {
      throw new Error(`Edit #${i + 1} requires string fields oldText and newText.`);
    }
    const normalizedOld = edit.oldText.replace(/\r\n/g, '\n');
    const normalizedNew = edit.newText.replace(/\r\n/g, '\n');
    if (normalizedOld.length === 0) {
      throw new Error(`Edit #${i + 1} oldText cannot be empty.`);
    }

    const firstIndex = working.indexOf(normalizedOld);
    if (firstIndex === -1) {
      throw new Error(
        `Edit #${i + 1} failed: oldText was not found in target file. Read the latest file lines first.`
      );
    }

    if (edit.replaceAll) {
      const parts = working.split(normalizedOld);
      appliedCount += parts.length - 1;
      working = parts.join(normalizedNew);
    } else {
      const secondIndex = working.indexOf(normalizedOld, firstIndex + normalizedOld.length);
      if (secondIndex !== -1) {
        throw new Error(
          `Edit #${i + 1} is ambiguous: oldText appears multiple times. Provide more surrounding context or set replaceAll: true.`
        );
      }
      working =
        working.slice(0, firstIndex) +
        normalizedNew +
        working.slice(firstIndex + normalizedOld.length);
      appliedCount += 1;
    }
  }

  return {
    content: usesCrlf ? working.replace(/\n/g, '\r\n') : working,
    appliedCount,
  };
}
