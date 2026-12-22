/** Shared test fixtures for the ownership package. */
export const EXAMPLE = `
teams:
  payments: { slack: "#payments-sec", jira: PAY, linear: null, github_team: "@acme/payments", notifyThreshold: medium }
  platform:
    slack: "#platform-alerts"
    onCallSlackGroup: "@platform-oncall"
    department: engineering
    github_team: acme/platform
  it-ops:
    channels: { servicenow: "IT-OPS", msteams: "it-ops" }
    department: it
rules:
  - match: { repo: "acme/payments-*" }
    team: payments
  - match: { image: "ghcr.io/acme/base-*" }
    team: platform
  - match: { vendor: "atlassian" }
    team: it-ops
default: security-triage
`;
