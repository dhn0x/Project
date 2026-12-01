// A dashboard metric tile.
type Tone = "default" | "good" | "warn" | "bad" | "muted";

const toneClass: Record<Tone, string> = {
  default: "text-gray-900",
  good: "text-green-600",
  warn: "text-amber-600",
  bad: "text-red-600",
  muted: "text-gray-400",
};

export function StatCard({
  label,
  value,
  tone = "default",
}: {
  label: string;
  value: number | string;
  tone?: Tone;
}) {
  return (
    <div className="rounded-lg border bg-white p-4 shadow-sm">
      <div className="text-xs uppercase tracking-wide text-gray-500">{label}</div>
      <div className={`mt-1 text-3xl font-semibold ${toneClass[tone]}`}>{value}</div>
    </div>
  );
}
