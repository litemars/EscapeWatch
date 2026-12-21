// Package checks holds the read-only isolation checks. Each check declares its
// access profile before running and consumes evidence without side effects, so
// checks are testable against fixtures and provably non-mutating.
//
// This package implements the ported privilege, namespace, filesystem, and
// Kubernetes-safe checks. Writability is always an access(2) metadata check,
// never an open-probe, per docs/safety-contract.md. As the catalog grows it
// will be split into subpackages per the roadmap
// (checks/{container,filesystem,runtime,kubernetes,kernel}).
package checks

import (
	"github.com/litemars/escapewatch/internal/discovery"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
	"github.com/litemars/escapewatch/internal/kube"
)

// Context carries the detected environment and the read-only evidence source a
// check evaluates against. Prober is the bounded network surface available only
// in the active mode; it is nil for local-only runs, so a check that uses it
// must nil-check first and declare its network endpoints in its AccessProfile.
type Context struct {
	Env    discovery.Environment
	Src    evidence.Source
	Prober evidence.Prober
	// Kube is the authenticated Kubernetes API client, present only in the
	// active mode and in-cluster; nil otherwise. A check must nil-check it and
	// confirm Available() before use.
	Kube kube.Client
}

// Check is a read-only isolation check. Evaluate must not mutate any state; it
// reads from ctx.Src and returns findings (possibly none).
type Check interface {
	ID() string
	Name() string
	Category() findings.Category
	Access() evidence.AccessProfile
	Evaluate(ctx Context) []findings.Finding
}

// Default returns the registered checks in deterministic order.
func Default() []Check {
	return []Check{
		// Runtime privileges
		CapabilitiesCheck{},
		AmbientCapabilitiesCheck{},
		SeccompCheck{},
		AppArmorCheck{},
		SELinuxCheck{},
		RootUserCheck{},
		NoNewPrivsCheck{},
		// Filesystem & mounts
		RuntimeSocketCheck{},
		SensitiveMountsCheck{},
		ReadOnlyRootfsCheck{},
		WritableCgroupCheck{},
		ProcSysWriteCheck{},
		DeviceMountsCheck{},
		CgroupReleaseAgentCheck{},
		WritableHostBindMountCheck{},
		// Namespaces
		HostPIDCheck{},
		HostNetworkCheck{},
		HostIPCCheck{},
		HostUTSCheck{},
		UserNamespaceAbsenceCheck{},
		// Runtime sockets (local, metadata only)
		UnixSocketDiscoveryCheck{},
		AbstractSocketCheck{},
		// Kernel vulnerabilities (version evidence only)
		DirtyPipeCheck{},
		OverlayFSCheck{},
		UnprivilegedBPFCheck{},
		IoUringUAFCheck{},
		// Secrets exposure (local, metadata/redacted)
		EnvironmentSecretsCheck{},
		MountedSecretsCheck{},
		ProcessEnvironCheck{},
		// Runtime versions (version evidence only; never executes a binary)
		RuncVersionCVE2024Check{},
		RuncVersion2025Check{},
		ContainerdAbstractSocketCheck{},
		CRIOVersionCheck{},
		BuildKitVersionCheck{},
		RuncCVE20195736Check{},
		RuncCVE202130465Check{},
		// Attack chains (correlated local evidence)
		PtraceHostPIDChainCheck{},
		SysAdminCgroupV1ChainCheck{},
		HostNetworkRootAbstractSocketChainCheck{},
		// Kubernetes (local, safe)
		ServiceAccountTokenCheck{},
		KubeconfigCheck{},
		// Kubernetes API (active mode only; GET/LIST + SelfSubject*Review)
		KubeAPIReachabilityCheck{},
		SelfSubjectRulesReviewCheck{},
		AdmissionWebhookFailurePolicyCheck{},
		// Cloud metadata (active mode only)
		CloudMetadataCheck{},
	}
}
