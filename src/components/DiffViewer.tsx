import type { FileDiffPayload } from '../shared/types.ts';

interface DiffViewerProps {
  diff: FileDiffPayload;
}

export function DiffViewer({ diff }: DiffViewerProps) {
  const lines = diff.unifiedDiff.split('\n');

  return (
    <div className="rounded-lg border border-[#1F2937] bg-[#0B0F17] overflow-hidden">
      <div className="flex items-center justify-between gap-4 px-3.5 py-2 border-b border-[#1F2937] bg-[#111827] text-xs">
        <span className="font-mono text-[#E6EDF3] truncate">{diff.path}</span>
        <div className="flex items-center gap-2 font-mono tabular-nums shrink-0 text-[#9CA3AF]">
          <span>{diff.action === 'patch' ? 'apply_patch' : 'write_file'}</span>
          <span aria-hidden="true">·</span>
          <span className="text-[#22C55E]">+{diff.additions}</span>
          <span className="text-[#EF4444]">-{diff.deletions}</span>
        </div>
      </div>
      <div className="overflow-x-auto max-h-80 overflow-y-auto p-2 font-mono text-xs leading-5">
        {lines.map((line, index) => {
          let rowClass = 'text-[#CBD5E1]';
          if (line.startsWith('+++') || line.startsWith('---')) {
            rowClass = 'text-[#94A3B8] font-medium';
          } else if (line.startsWith('@@')) {
            rowClass = 'text-[#60A5FA] bg-[#1E293B]/60';
          } else if (line.startsWith('+')) {
            rowClass = 'text-[#86EFAC] bg-[#16A34A]/15';
          } else if (line.startsWith('-')) {
            rowClass = 'text-[#FCA5A5] bg-[#DC2626]/15';
          }
          return (
            <div key={index} className={`px-2 py-0.5 whitespace-pre ${rowClass}`}>
              {line || ' '}
            </div>
          );
        })}
      </div>
    </div>
  );
}
