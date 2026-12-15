// Calm static background (operator decision, Dec 2026: the live aurora/particles
// were distracting — «گیج میکنه نمیتونم تمرکز کنم»). Dark theme is a
// solid very dark navy; light theme a calm static wash. No animation,
// no particles, nothing moving behind the operator's work.
import { useUI } from "../stores/ui";

export default function LiveBackground() {
  const theme = useUI((s) => s.theme);
  return (
    <div
      aria-hidden
      className={theme === "dark" ? "live-bg" : "live-bg live-bg-light"}
    />
  );
}
