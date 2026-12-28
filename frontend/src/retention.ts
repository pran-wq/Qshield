export interface SavedScan { host: string; org: string; score: number; grade: string; at: string; certDaysLeft: number | null; rescanDue: string }
export interface Task { id: string; title: string; owner: string; due: string; done: boolean }
const read = <T,>(k: string, d: T): T => { try { return JSON.parse(localStorage.getItem(k) ?? "") as T; } catch { return d; } };
export const savedScans = (): SavedScan[] => read("qshield:scans", []);
export const saveScan = (s: SavedScan) => localStorage.setItem("qshield:scans", JSON.stringify([s, ...savedScans()].slice(0, 50)));
export const tasks = (): Task[] => read("qshield:tasks", []);
export const saveTasks = (t: Task[]) => localStorage.setItem("qshield:tasks", JSON.stringify(t));
export const alertPrefs = () => read("qshield:alerts", { email: "", whatsapp: "", weeklyDigest: true });
export const saveAlertPrefs = (p: unknown) => localStorage.setItem("qshield:alerts", JSON.stringify(p));
export const answers = (): Record<string, string> => read("qshield:answers", {});
export const saveAnswers = (a: Record<string, string>) => localStorage.setItem("qshield:answers", JSON.stringify(a));
export const QUESTIONS = [
  "Do you maintain a cryptographic inventory / CBOM?",
  "Which TLS versions do you support?",
  "How do you manage certificate expiry?",
  "What is your post-quantum migration plan?",
  "Where is customer data encrypted, and with which algorithms?",
];
