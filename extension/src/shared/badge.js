/**
 * Visual styling & Chrome action badge configuration for the Classic Plus/Minus Grade Scale.
 * Designed for a clean, light enterprise cloud UI aesthetic.
 */

const EMERALD_DEEP = {
  badgeBg: "#047857",
  badgeFg: "#FFFFFF",
  accent: "#047857",
  ringBorder: "#059669",
  ringBg: "#ECFDF5",
  pillBg: "#ECFDF5",
  pillBorder: "#A7F3D0",
  pillFg: "#065F46"
};

const EMERALD = {
  badgeBg: "#059669",
  badgeFg: "#FFFFFF",
  accent: "#059669",
  ringBorder: "#10B981",
  ringBg: "#ECFDF5",
  pillBg: "#ECFDF5",
  pillBorder: "#A7F3D0",
  pillFg: "#065F46"
};

const TEAL = {
  badgeBg: "#0F766E",
  badgeFg: "#FFFFFF",
  accent: "#0F766E",
  ringBorder: "#14B8A6",
  ringBg: "#F0FDFA",
  pillBg: "#F0FDFA",
  pillBorder: "#99F6E4",
  pillFg: "#115E59"
};

const BLUE = {
  badgeBg: "#1D4ED8",
  badgeFg: "#FFFFFF",
  accent: "#1D4ED8",
  ringBorder: "#3B82F6",
  ringBg: "#EFF6FF",
  pillBg: "#EFF6FF",
  pillBorder: "#BFDBFE",
  pillFg: "#1E40AF"
};

const AMBER = {
  badgeBg: "#B45309",
  badgeFg: "#FFFFFF",
  accent: "#B45309",
  ringBorder: "#F59E0B",
  ringBg: "#FFFBEB",
  pillBg: "#FFFBEB",
  pillBorder: "#FDE68A",
  pillFg: "#92400E"
};

const ORANGE = {
  badgeBg: "#C2410C",
  badgeFg: "#FFFFFF",
  accent: "#C2410C",
  ringBorder: "#F97316",
  ringBg: "#FFF7ED",
  pillBg: "#FFF7ED",
  pillBorder: "#FED7AA",
  pillFg: "#9A3412"
};

const CRIMSON = {
  badgeBg: "#B91C1C",
  badgeFg: "#FFFFFF",
  accent: "#B91C1C",
  ringBorder: "#EF4444",
  ringBg: "#FEF2F2",
  pillBg: "#FEF2F2",
  pillBorder: "#FECACA",
  pillFg: "#991B1B"
};

export const GRADE_STYLES = {
  "A+": { ...EMERALD_DEEP, badgeText: "A+", pillText: "Quantum Ready + Extra Credit" },
  A: { ...EMERALD, badgeText: "A", pillText: "Quantum Ready" },
  "A-": { ...TEAL, badgeText: "A-", pillText: "Quantum Ready" },
  "B+": { ...BLUE, badgeText: "B+", pillText: "Good Quantum Readiness" },
  B: { ...BLUE, badgeText: "B", pillText: "Moderate Quantum Readiness" },
  "B-": { ...BLUE, badgeText: "B-", pillText: "Partial Quantum Readiness" },
  "C+": { ...AMBER, badgeText: "C+", pillText: "Transitional Posture" },
  C: { ...AMBER, badgeText: "C", pillText: "Transitional Posture" },
  "C-": { ...AMBER, badgeText: "C-", pillText: "Weak Quantum Posture" },
  "D+": { ...ORANGE, badgeText: "D+", pillText: "Classical Only — Not Quantum Ready" },
  D: { ...ORANGE, badgeText: "D", pillText: "Classical Only — Not Quantum Ready" },
  "D-": { ...ORANGE, badgeText: "D-", pillText: "Classical Only — Not Quantum Ready" },
  F: { ...CRIMSON, badgeText: "F", pillText: "Not Quantum Ready" },
  "N/A": {
    badgeText: "",
    badgeBg: "#64748B",
    badgeFg: "#FFFFFF",
    accent: "#475569",
    ringBorder: "#CBD5E1",
    ringBg: "#F8FAFC",
    pillBg: "#F1F5F9",
    pillBorder: "#CBD5E1",
    pillFg: "#475569",
    pillText: "Internal / Local Page"
  }
};

export function getGradeStyle(grade) {
  return GRADE_STYLES[grade] || GRADE_STYLES["N/A"];
}
