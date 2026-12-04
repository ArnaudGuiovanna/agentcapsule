package api

// Release is the release this binary was built for. The release build
// stamps it (-ldflags "-X github.com/ArnaudGuiovanna/agentcapsule/internal/api.Release=v0.1.26");
// an unstamped binary says development. GET /v1/version answers it (SDK-06).
var Release = "development"

// APIVersion is the version of the contract the server implements:
// openapi/openapi.yaml's info.version, which a test compares. Within
// api_major 1 the contract only grows; an operation added after v0.1.18
// names its first release in x-since.
const APIVersion = "0.1.26"
