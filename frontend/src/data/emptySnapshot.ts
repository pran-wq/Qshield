import type { OrganizationSnapshot } from "../types/domain";
/** Honest empty workspace. No fictional organization, suppliers, assets or reports anywhere in the product. */
export const emptySnapshot: OrganizationSnapshot = {
  organization: { id: "", name: "", domain: null, industry: null, authorized: null, budget: null, targetDeadline: null, assessmentMode: null },
  suppliers: [], products: [], assets: [], evidence: [], businessServices: [], dependencies: [],
  migrationTasks: [], passports: [], projectedCompletion: null, projectedCostUsd: null,
  priorityActions: [], dataStatus: "empty", source: "live", discoveryFindings: [], applications: [], evidenceRequests: [],
};
