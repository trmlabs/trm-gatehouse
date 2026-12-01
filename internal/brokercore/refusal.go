package brokercore

// RefusalReasonField is the ErrorResponse field carrying the broker's refusal code; PostgreSQL
// never sends it, so a relay can tell a broker refusal from a server error.
const RefusalReasonField byte = 'G'

// RefusalHeader carries the broker's refusal code on its own HTTP refusals; it is stripped
// from upstream responses so a destination's answer never reads as one.
const RefusalHeader = "X-Gatehouse-Refusal"

// RefusalRefHeader names the session of the audit row that records a refusal, its own or the one it folds into; stripped from upstream responses like RefusalHeader.
const RefusalRefHeader = "X-Gatehouse-Refusal-Ref"
