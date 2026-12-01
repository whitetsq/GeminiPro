import { useState, type FormEvent } from 'react';
import { Lock, ArrowRight, KeyRound } from 'lucide-react';
import { loginConsolePasscode } from '../client/api.ts';

interface ConsoleAuthGateProps {
  onAuthenticated: (sessionToken: string) => void;
}

export function ConsoleAuthGate({ onAuthenticated }: ConsoleAuthGateProps) {
  const [passcode, setPasscode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const trimmed = passcode.trim();
    if (!trimmed) {
      setError('请输入控制台解锁口令。');
      return;
    }

    setSubmitting(true);
    try {
      const result = await loginConsolePasscode(trimmed);
      onAuthenticated(result.sessionToken);
    } catch (err) {
      setError(err instanceof Error ? err.message : '验证失败，请重试。');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0B0F17] text-[#E6EDF3] flex items-center justify-center p-6">
      <div className="w-full max-w-md border border-[#1F2937] bg-[#111827] rounded-xl p-8">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-9 h-9 rounded-lg bg-[#172033] border border-[#2D3A4F] flex items-center justify-center text-[#3B82F6]">
            <Lock className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-white tracking-tight">GeminiPro</h1>
            <p className="text-xs text-[#94A3B8]">控制台已锁定</p>
          </div>
        </div>

        <p className="text-sm text-[#CBD5E1] leading-6 mb-6">
          请输入你设置的管理员口令以解锁 GeminiPro 控制台。
        </p>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="console-passcode" className="block text-xs font-medium text-[#CBD5E1] mb-1.5">
              解锁口令
            </label>
            <div className="relative">
              <KeyRound className="w-4 h-4 text-[#64748B] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="console-passcode"
                type="password"
                autoFocus
                autoComplete="current-password"
                value={passcode}
                onChange={(e) => setPasscode(e.target.value)}
                placeholder="输入管理员口令"
                className="w-full pl-10 pr-3.5 py-2.5 text-sm rounded-lg bg-[#0B0F17] border border-[#2D3A4F] text-white placeholder-[#64748B] focus:outline-none focus:border-[#3B82F6] transition-colors"
              />
            </div>
          </div>

          {error && (
            <div className="text-xs text-[#FCA5A5] bg-[#DC2626]/10 border border-[#DC2626]/30 rounded-lg px-3 py-2.5">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 text-white text-sm font-medium transition-colors cursor-pointer"
          >
            <span>{submitting ? '正在验证...' : '解锁进入控制台'}</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        </form>
      </div>
    </div>
  );
}
