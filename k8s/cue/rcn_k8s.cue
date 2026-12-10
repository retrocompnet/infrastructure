// Package rcnk8s defines CUE schema and security/Raft-quorum/zero-key policy
// validation for all Retrocomp Network (RCN) Kubernetes manifests.
//
// Usage:
//   cue vet -c -d '#Resource' rcn_k8s.cue ../namespace.yaml ../coord-*.yaml ../relay-*.yaml
//   kubectl kustomize .. | cue vet -c -d '#Resource' rcn_k8s.cue yaml: -
package rcnk8s

import (
	"list"
	"net"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// 1. Common Primitives & Universal Resource Hygiene
// ---------------------------------------------------------------------------

// Strict DNS-1123 lowercase label ([a-z0-9-]+, 1..63 chars, no leading/trailing hyphen).
#DNS1123Label: string & =~"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"

// Every container image must be pinned to a semver release tag (e.g. :v0.1.0),
// never :latest and never a raw commit SHA or untagged digest.
#SemverTag:          string & =~"^v[0-9]+\\.[0-9]+\\.[0-9]+([.-][0-9A-Za-z.-]+)?$"
#PinnedImage:        string & =~"^[^:@]+:v[0-9]+\\.[0-9]+\\.[0-9]+([.-][0-9A-Za-z.-]+)?$"
#OfficialCoordImage: string & =~"^ghcr\\.io/retrocompnet/coord:v[0-9]+\\.[0-9]+\\.[0-9]+([.-][0-9A-Za-z.-]+)?$"
#OfficialRelayImage: string & =~"^ghcr\\.io/retrocompnet/relay:v[0-9]+\\.[0-9]+\\.[0-9]+([.-][0-9A-Za-z.-]+)?$"

#CPUQuantity:    string & =~"^[0-9]+(\\.[0-9]+)?m?$"
#MemoryQuantity: string & =~"^[0-9]+(\\.[0-9]+)?(Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E)?$"

#Labels: [string]: string

#NamespacedMetadata: {
	name!:      #DNS1123Label
	namespace!: "rcn"
	labels?:    #Labels
	annotations?: [string]: string
}

#LabelSelector: {
	matchLabels?: #Labels
	matchExpressions?: [...{
		key!:      string & !=""
		operator!: "In" | "NotIn" | "Exists" | "DoesNotExist"
		values?: [...string]
	}]
}

// ---------------------------------------------------------------------------
// 2. Pod & Container Security Hardening (StatefulSet & Deployment)
// ---------------------------------------------------------------------------

#PodSecurityContext: {
	runAsNonRoot!:        true
	runAsUser!:           int & >=1000
	runAsGroup?:          int & >=1000
	fsGroup?:             int & >=1000
	fsGroupChangePolicy?: "OnRootMismatch" | "Always"
	seccompProfile!: {
		type!: "RuntimeDefault"
	}
}

#ContainerSecurityContext: {
	allowPrivilegeEscalation!: false
	readOnlyRootFilesystem!:   true
	privileged?:               false
	runAsNonRoot?:             true
	runAsUser?:                int & >=1000
	runAsGroup?:               int & >=1000
	capabilities!: {
		drop!: [string, ...string]
		_dropAll: true & (len([for c in drop if c == "ALL" {c}]) > 0)
		add?: []
	}
}

#Resources: {
	requests!: {
		cpu!:    #CPUQuantity
		memory!: #MemoryQuantity
	}
	limits!: {
		cpu!:    #CPUQuantity
		memory!: #MemoryQuantity
	}
}

#Probe: {
	({
		tcpSocket!: {
			port!: (int & >=1 & <=65535) | #DNS1123Label
			host?: _|_
		}
		httpGet?: _|_
	} | {
		httpGet!: {
			path!:   string & =~"^/"
			port!:   (int & >=1 & <=65535) | #DNS1123Label
			scheme?: "HTTP" | "HTTPS"
			host?:   _|_
		}
		tcpSocket?: _|_
	})
	exec?:                _|_
	grpc?:                _|_
	initialDelaySeconds?: int & >=0
	periodSeconds?:       int & >=1
	timeoutSeconds?:      int & >=1
	successThreshold?:    int & >=1
	failureThreshold?:    int & >=1
}

#ContainerPort: {
	name?:          #DNS1123Label
	containerPort!: int & >=1 & <=65535
	protocol?:      "TCP" | "UDP" | "SCTP"
	hostPort?:      _|_
}

#EnvVar: {
	name!:  string & !=""
	value?: string
	valueFrom?: {
		fieldRef?: {fieldPath!: string & !="", apiVersion?: string}
		resourceFieldRef?: {resource!: string & !="", containerName?: string, divisor?: string}
		configMapKeyRef?: {name!: #DNS1123Label, key!: string & !="", optional?: bool}
		secretKeyRef?: _|_
	}
}

#EnvFromSource: {
	prefix?: string
	configMapRef?: {name!: #DNS1123Label, optional?: bool}
	secretRef?: _|_
}

#VolumeMount: {
	name!:      #DNS1123Label
	mountPath!: string & =~"^/[^\\n\\r]+$" & !~"/$"
	subPath?:   string & !=""
	readOnly?:  bool
}

#Container: {
	name!:            #DNS1123Label
	image!:           #PinnedImage
	imagePullPolicy?: "Always" | "IfNotPresent" | "Never"
	command?: [...string]
	args?: [...string]
	env?: [...#EnvVar]
	envFrom?: [...#EnvFromSource]
	ports?: [...#ContainerPort]
	securityContext!: #ContainerSecurityContext
	resources!:       #Resources
	livenessProbe?:   #Probe
	readinessProbe?:  #Probe
	startupProbe?:    #Probe
	volumeMounts?: [...#VolumeMount]

	if volumeMounts != _|_ {
		_mountPaths: {
			for m in volumeMounts {
				(strings.TrimSuffix(m.mountPath, "/")): true
			}
		}
		_uniqueMountPaths: true & (len(_mountPaths) == len(volumeMounts))
	}
}

// Secret volumes MUST restrict file permissions strictly to 0400 (owner read-only).
#SecretVolumeSource: {
	secretName!:  #DNS1123Label
	defaultMode!: 0o400
	optional?:    bool
	items?: [...{
		key!:  string & !=""
		path!: string & !=""
		mode?: 0o400
	}]
}

#ConfigMapVolumeSource: {
	name!:        #DNS1123Label
	defaultMode!: 0o400 | 0o440 | 0o444
	optional?:    bool
	items?: [...{
		key!:  string & !=""
		path!: string & !=""
		mode?: 0o400 | 0o440 | 0o444
	}]
}

#EmptyDirVolumeSource: {
	medium?:    "" | "Memory"
	sizeLimit?: #MemoryQuantity
}

// Ephemeral per-pod TLS volume issued via cert-manager CSI driver (zero pod
// TLS private keys persisted in Kubernetes Secrets/etcd).
#CSIVolumeSource: {
	driver!:   "csi.cert-manager.io"
	readOnly!: true
	volumeAttributes!: {
		"csi.cert-manager.io/issuer-name"!:        "rcn-raft-ca"
		"csi.cert-manager.io/issuer-kind"!:        "Issuer"
		"csi.cert-manager.io/issuer-group"!:       "cert-manager.io"
		"csi.cert-manager.io/common-name"!:        "${POD_NAME}"
		dnsNames="csi.cert-manager.io/dns-names"!: string & =~"^[^,\\s]+(,[^,\\s]+)*$"
		"csi.cert-manager.io/ip-sans"!:            "10.254.254.254"
		"csi.cert-manager.io/uri-sans"!:           "spiffe://retrocomp.network/coord/${POD_NAME}"
		"csi.cert-manager.io/key-algorithm"!:      "ECDSA"
		"csi.cert-manager.io/key-size"!:           "384"
		"csi.cert-manager.io/key-usages"!:         "server auth,client auth"
		"csi.cert-manager.io/duration"!:           string & =~"^([1-9]|[1-9][0-9]|[1-6][0-9]{2}|7[01][0-9]|720)h$"
		"csi.cert-manager.io/fs-group"!:           "10001"

		_dnsEntries:          strings.Split(dnsNames, ",")
		_exactCoordDNSCount:  true & (len(_dnsEntries) == 3)
		_hasCoordPublicDNS:   true & list.Contains(_dnsEntries, "coord.retrocomp.network")
		_hasCoordHeadlessDNS: true & list.Contains(_dnsEntries, "${POD_NAME}.coord-headless.rcn.svc.cluster.local")
		_hasCoordSvcDNS:      true & list.Contains(_dnsEntries, "coord-public.rcn.svc.cluster.local")
	}
}

#Volume: {
	name!:   #DNS1123Label
	secret!: #SecretVolumeSource
} | {
	name!:      #DNS1123Label
	configMap!: #ConfigMapVolumeSource
} | {
	name!:     #DNS1123Label
	emptyDir!: #EmptyDirVolumeSource
} | {
	name!: #DNS1123Label
	csi!:  #CSIVolumeSource
}

// Blind Relay Zero-Key Isolation (Rocq `no_central_data_termination`):
// Relays hold ZERO private keys and may ONLY mount configMap or emptyDir volumes.
#RelayVolume: {
	name!:      #DNS1123Label
	configMap!: #ConfigMapVolumeSource
} | {
	name!:     #DNS1123Label
	emptyDir!: #EmptyDirVolumeSource
}

#PodAffinityTerm: {
	labelSelector?: #LabelSelector
	topologyKey!:   string & !=""
	namespaces?: [...#DNS1123Label]
}

#WeightedPodAffinityTerm: {
	weight!:          int & >=1 & <=100
	podAffinityTerm!: #PodAffinityTerm
}

#PodAntiAffinity: {
	preferredDuringSchedulingIgnoredDuringExecution?: [...#WeightedPodAffinityTerm]
	requiredDuringSchedulingIgnoredDuringExecution?: [...#PodAffinityTerm]
}

#Affinity: {
	podAntiAffinity?: #PodAntiAffinity
}

#PodSpec: {
	automountServiceAccountToken!:  false
	terminationGracePeriodSeconds?: int & >=1
	securityContext!:               #PodSecurityContext
	affinity?:                      #Affinity
	volumes?: [...#Volume]

	// Enforce unique volume names across volumes.
	_volNames: {
		if volumes != _|_ {
			for v in volumes {
				(v.name): true
			}
		}
	}
	if volumes != _|_ {
		_uniqueVolNames: true & (len(_volNames) == len(volumes))
	}

	// Collect all declared secret and CSI volume names to enforce readOnly mounts.
	_secretVols: {
		if volumes != _|_ {
			for v in volumes if v.secret != _|_ {
				(v.name): true
			}
		}
	}
	_csiVols: {
		if volumes != _|_ {
			for v in volumes if v.csi != _|_ {
				(v.name): true
			}
		}
	}

	_checkedContainer: #Container & {
		volumeMounts?: [...{
			name!: #DNS1123Label
			if _secretVols[name] != _|_ || _csiVols[name] != _|_ {
				readOnly!: true
			}
		}]
	}

	containers!: [_checkedContainer, ..._checkedContainer]
	initContainers?: [..._checkedContainer]
}

#PodTemplateSpec: {
	metadata!: {
		labels!: #Labels
		annotations?: [string]: string
	}
	spec!: #PodSpec
}

// ---------------------------------------------------------------------------
// 3. Kubernetes Resource Schemas & RCN Domain Invariants
// ---------------------------------------------------------------------------

#Namespace: {
	apiVersion!: "v1"
	kind!:       "Namespace"
	metadata!: {
		name!: "rcn"
		labels!: {
			"app.kubernetes.io/part-of"!:                  "rcn"
			"pod-security.kubernetes.io/enforce"!:         "restricted"
			"pod-security.kubernetes.io/audit"!:           "restricted"
			"pod-security.kubernetes.io/warn"!:            "restricted"
			"pod-security.kubernetes.io/enforce-version"?: "latest"
			"pod-security.kubernetes.io/audit-version"?:   "latest"
			"pod-security.kubernetes.io/warn-version"?:    "latest"
			[string]:                                      string
		}
		annotations?: [string]: string
	}
}

#PersistentVolumeClaimTemplate: {
	metadata!: {
		name!:   #DNS1123Label
		labels?: #Labels
		annotations?: [string]: string
	}
	spec!: {
		accessModes!: ["ReadWriteOnce"]
		storageClassName?: #DNS1123Label
		resources!: {
			requests!: {
				storage!: #MemoryQuantity
			}
		}
	}
}

#CoordStatefulSetInvariants: {
	let _podSpec = spec.template.spec
	let _c = _podSpec.containers[0]

	_noPathTraversal: !~"\\.\\." & !~"//" & !~"/\\.((/|$))"
	_noEnvExpand:     !~"\\$\\("
	_varDataPath:     string & =~"^/var/lib/rcn/\\S+$" & _noPathTraversal & _noEnvExpand
	_keysStaticPath:  string & =~"^/etc/rcn/keys/\\S+$" & _noPathTraversal & _noEnvExpand

	_coordPodAffinityTerm: {
		labelSelector!: {
			matchLabels!: {
				"app.kubernetes.io/name"!: "coord"
			}
			matchExpressions?: _|_
			_exactMatchLabels: true & (len(matchLabels) == 1)
		}
		topologyKey!: string & !=""
		namespaces?:  _|_
	}

	_coordContainerPort: {
		name!:          "grpc-tls"
		containerPort!: 9443
		protocol!:      "TCP"
		hostPort?:      _|_
	} | {
		name!:          "raft"
		containerPort!: 9444
		protocol!:      "TCP"
		hostPort?:      _|_
	} | {
		name!:          "stun"
		containerPort!: 3478
		protocol!:      "UDP"
		hostPort?:      _|_
	} | {
		name!:          "dns"
		containerPort!: 5353
		protocol!:      "UDP"
		hostPort?:      _|_
	} | {
		name!:          "metrics"
		containerPort!: 9090
		protocol!:      "TCP"
		hostPort?:      _|_
	}

	metadata!: name!: "coord"

	spec!: {
		// Odd Raft consensus quorum (3 or 5 replicas).
		replicas!:    3 | 5
		serviceName!: "coord-headless"
		updateStrategy!: {
			type!: "RollingUpdate"
		}
		selector!: {
			matchLabels!: {
				"app.kubernetes.io/name"!: "coord"
			}
			matchExpressions?: _|_
		}
		volumeClaimTemplates!: [#PersistentVolumeClaimTemplate, ...#PersistentVolumeClaimTemplate]

		template!: {
			metadata!: labels!: {
				"app.kubernetes.io/name"!:      "coord"
				"app.kubernetes.io/component"!: "coord"
				[string]:                       string
			}
			spec!: {
				// Spread Raft voters across distinct nodes via kubernetes.io/hostname.
				affinity!: podAntiAffinity!: {
					preferredDuringSchedulingIgnoredDuringExecution?: [...{
						weight!:          int & >=1 & <=100
						podAffinityTerm!: _coordPodAffinityTerm
					}]
					requiredDuringSchedulingIgnoredDuringExecution?: [..._coordPodAffinityTerm]

					_prefHostCount: {
						if preferredDuringSchedulingIgnoredDuringExecution != _|_ {
							len([
								for t in preferredDuringSchedulingIgnoredDuringExecution
								if t.podAffinityTerm.topologyKey == "kubernetes.io/hostname" {t},
							])
						}
						if preferredDuringSchedulingIgnoredDuringExecution == _|_ {
							0
						}
					}
					_reqHostCount: {
						if requiredDuringSchedulingIgnoredDuringExecution != _|_ {
							len([
								for t in requiredDuringSchedulingIgnoredDuringExecution
								if t.topologyKey == "kubernetes.io/hostname" {t},
							])
						}
						if requiredDuringSchedulingIgnoredDuringExecution == _|_ {
							0
						}
					}
					_hasHostnameAntiAffinity: true & ((_prefHostCount + _reqHostCount) > 0)
				}

				volumes!: [#Volume, ...#Volume]

				containers!: [{
					name!:  "coord"
					image!: #OfficialCoordImage

					// Forbid overriding the image entrypoint so manifests cannot
					// bypass args validation (e.g. via /bin/sh -c or trailing "--").
					command?: _|_

					// Strict env allowlist: only POD_NAME (metadata.name fieldRef) and
					// RAFT_ID_FROM_HOSTNAME ("true") are permitted. Blocks LD_PRELOAD,
					// ENV, PATH, COORD_TLS_DIR, TLS_CERT_FROM_ORDINAL, etc.
					env!: [...{
						name!: "POD_NAME" | "RAFT_ID_FROM_HOSTNAME"
						if name == "POD_NAME" {
							value?: _|_
							valueFrom!: {
								fieldRef!: {
									fieldPath!:  "metadata.name"
									apiVersion?: string
								}
								resourceFieldRef?: _|_
								configMapKeyRef?:  _|_
								secretKeyRef?:     _|_
							}
						}
						if name == "RAFT_ID_FROM_HOSTNAME" {
							value!:     "true"
							valueFrom?: _|_
						}
					}]
					envFrom?: _|_

					livenessProbe!:  #Probe
					readinessProbe!: #Probe
					ports!: [_coordContainerPort, _coordContainerPort, _coordContainerPort, _coordContainerPort, _coordContainerPort]
					args!: [string, ...string]
					volumeMounts!: [...#VolumeMount & {
						mountPath!: _noPathTraversal
					}]
				}]
			}
		}
	}

	_selectorMatchesTemplate: true & (len([
		for k, v in spec.selector.matchLabels
		if v == "" {k},
		for k, v in spec.selector.matchLabels
		if spec.template.metadata.labels[k] == _|_ {k},
		for k, v in spec.selector.matchLabels
		if spec.template.metadata.labels[k] != _|_
		if spec.template.metadata.labels[k] != v {k},
	]) == 0)

	_pvcNames: {
		for pvc in spec.volumeClaimTemplates {
			(pvc.metadata.name): true
		}
	}
	_uniquePVCNames: true & (len(_pvcNames) == len(spec.volumeClaimTemplates))
	_collidingPVCVolumes: [
		for v in _podSpec.volumes
		if _pvcNames[v.name] != _|_ {v.name},
	]
	_noPVCVolumeCollision: true & (len(_collidingPVCVolumes) == 0)

	_rwoPVCs: {
		for pvc in spec.volumeClaimTemplates
		if len(pvc.spec.accessModes) == 1 && pvc.spec.accessModes[0] == "ReadWriteOnce" {
			(pvc.metadata.name): true
		}
	}

	// Forbid initContainers and sidecars on coordinator Pods so no extra
	// container can override command or read mounted signing/TLS Secrets.
	_noInitContainers: true & (_podSpec.initContainers == _|_)
	_singleContainer:  true & (len(_podSpec.containers) == 1)

	// Map each declared Secret, CSI, and ConfigMap volume name to its backing target.
	_secretNameByVol: {
		for v in _podSpec.volumes
		if v.secret != _|_ {
			(v.name): v.secret.secretName
		}
	}
	_csiDriverByVol: {
		for v in _podSpec.volumes
		if v.csi != _|_ {
			(v.name): v.csi.driver
		}
	}
	_configMapNameByVol: {
		for v in _podSpec.volumes
		if v.configMap != _|_ {
			(v.name): v.configMap.name
		}
	}

	_exactEnvLen: true & (len(_c.env) == 2)
	_podNameEnvCount: true & (len([
		for e in _c.env
		if e.name == "POD_NAME" {e},
	]) == 1)
	_raftIDFromHostnameEnvCount: true & (len([
		for e in _c.env
		if e.name == "RAFT_ID_FROM_HOSTNAME" {e},
	]) == 1)

	_coordPortNames: {
		for p in _c.ports {
			(p.name): true
		}
	}
	_uniqueCoordPorts: true & (len(_coordPortNames) == len(_c.ports))
	_hasCoordGRPCPort: true & (len([for p in _c.ports if p.name == "grpc-tls" {p}]) == 1)
	_hasCoordRaftPort: true & (len([for p in _c.ports if p.name == "raft" {p}]) == 1)
	_hasCoordSTUNPort: true & (len([for p in _c.ports if p.name == "stun" {p}]) == 1)
	_hasCoordDNSPort: true & (len([for p in _c.ports if p.name == "dns" {p}]) == 1)
	_hasCoordMetricsPort: true & (len([for p in _c.ports if p.name == "metrics" {p}]) == 1)

	// Enforce strict canonical Go flag grammar on coord args using the exact
	// allowlist of production coord flags (explicitly rejecting --pub-out,
	// --generate-key, --auto-gen-key, --raft-id, unknown flags, duplicates,
	// flag terminators, positional tokens, and bare flags swallowing
	// subsequent flags or empty values).
	_coordValueFlagNames: "listen|stun-listen|dns-listen|metrics-listen|db-path|raft-wal-path|key-file|tls-cert|tls-key|tls-client-ca|raft-tls-ca|auth-mode|raft-listen|raft-peers|max-ips-per-node|max-conns-per-ip|max-conns-global|reaper-interval|neglect-ttl"
	_coordBoolFlagNames:  "compact-broadcast|enable-reaper"
	_boolFlagRE:          "^--?(" + _coordBoolFlagNames + ")$"
	_boolInlineFlagRE:    "^--?(" + _coordBoolFlagNames + ")=(true|false)$"
	_inlineFlagRE:        "^--?(" + _coordValueFlagNames + ")=.+$"
	_bareFlagRE:          "^--?(" + _coordValueFlagNames + ")$"
	_forbiddenCoordArgs: [
		for a in _c.args
		if a == "" || a == "-" || a == "--" || a =~ "^--?(pub-out|generate-key|auto-gen-key|raft-id)($|=)" {a},
	]
	_noForbiddenCoordArgs: true & (len(_forbiddenCoordArgs) == 0)
	_invalidArgs: [
		for a in _c.args
		if a == "" {a},
		for a in _c.args
		if a =~ "^-"
		if !(a =~ _inlineFlagRE) && !(a =~ _boolInlineFlagRE) && !(a =~ _boolFlagRE) && !(a =~ _bareFlagRE) {a},
		for i, a in _c.args
		if a =~ _bareFlagRE
		if i+1 == len(_c.args) {a},
		for i, a in _c.args
		if a =~ _bareFlagRE
		if i+1 < len(_c.args)
		if _c.args[i+1] == "" || _c.args[i+1] =~ "^-" {a},
		for i, a in _c.args
		if a != "" && !(a =~ "^-")
		if i == 0 {a},
		for i, a in _c.args
		if a != "" && !(a =~ "^-")
		if i > 0
		if !(_c.args[i-1] =~ _bareFlagRE) {a},
	]
	_canonicalArgs: true & (len(_invalidArgs) == 0)

	// Reject duplicate flags across all coord args (regardless of single/double dash or inline form).
	_coordFlagTokens: [
		for a in _c.args
		if a =~ "^-" {a},
	]
	_coordFlagNamesSeen: {
		for a in _coordFlagTokens {
			(strings.TrimPrefix(strings.TrimPrefix(strings.SplitN(a, "=", 2)[0], "--"), "-")): true
		}
	}
	_noDuplicateCoordFlags: true & (len(_coordFlagNamesSeen) == len(_coordFlagTokens))

	// Exact-count-1 validation for every required coordinator flag
	// across both --flag=val and [--flag, val] (single- or double-dash).
	_flags: {
		for name in [
			"listen",
			"db-path",
			"raft-wal-path",
			"raft-listen",
			"raft-peers",
			"key-file",
			"tls-cert",
			"tls-key",
			"tls-client-ca",
			"raft-tls-ca",
			"auth-mode",
		] {
			(name): {
				all: [
					for a in _c.args
					if a =~ ("^--?" + name + "($|=)") {a},
				]
				vals: [
					for a in _c.args
					if a =~ ("^--?" + name + "=") {strings.SplitN(a, "=", 2)[1]},
					for i, a in _c.args
					if a =~ ("^--?" + name + "$")
					if i+1 < len(_c.args) {_c.args[i+1]},
				]
				exactOne: true & (len(all) == 1 && len(vals) == 1)
			}
		}

		"listen": vals: [string & =~"^(0\\.0\\.0\\.0)?:9443$"]
		"db-path": vals: [_varDataPath]
		"raft-wal-path": vals: [_varDataPath]
		"raft-listen": vals: [string & =~"^(0\\.0\\.0\\.0)?:9444$"]
		"raft-peers": vals: [string & =~"^\\S+$" & _noEnvExpand]
		"key-file": vals: [_keysStaticPath]
		"tls-cert": vals: ["/etc/rcn/tls/tls.crt"]
		"tls-key": vals: ["/etc/rcn/tls/tls.key"]
		"tls-client-ca": vals: ["/etc/rcn/client-ca/ca.crt"]
		"raft-tls-ca": vals: ["/etc/rcn/tls/ca.crt"]
		"auth-mode": vals: ["mtls"]

		// Optional STUN, DNS, and Prometheus metrics listen flags (when present)
		// must match their declared containerPorts (:3478, :5353, and :9090).
		for name in [
			"stun-listen",
			"dns-listen",
			"metrics-listen",
		] {
			(name): {
				all: [
					for a in _c.args
					if a =~ ("^--?" + name + "($|=)") {a},
				]
				vals: [
					for a in _c.args
					if a =~ ("^--?" + name + "=") {strings.SplitN(a, "=", 2)[1]},
					for i, a in _c.args
					if a =~ ("^--?" + name + "$")
					if i+1 < len(_c.args) {_c.args[i+1]},
				]
				atMostOne: true & (len(all) <= 1 && len(vals) == len(all))
			}
		}

		"stun-listen": vals: [...(string & =~"^(0\\.0\\.0\\.0)?:3478$")]
		"dns-listen": vals: [...(string & =~"^(0\\.0\\.0\\.0)?:5353$")]
		"metrics-listen": vals: [...(string & =~"^(0\\.0\\.0\\.0)?:9090$")]
	}

	// Coordinator SQLite DB and Raft WAL must be distinct paths.
	_distinctDBAndRaftWAL: true & (len([
		for d in _flags["db-path"].vals
		for w in _flags["raft-wal-path"].vals
		if strings.TrimSuffix(d, "/") != strings.TrimSuffix(w, "/") {true},
	]) == 1)

	// Validate --raft-peers contains the exact bijective set of spec.replicas
	// entries mapping i in 0..(spec.replicas-1) to:
	//   "<i+1>=https://coord-<i>.coord-headless.rcn.svc.cluster.local:9444"
	_expectedRaftPeers: [
		for i in list.Range(0, spec.replicas, 1) {
			"\(i+1)=https://coord-\(i).coord-headless.rcn.svc.cluster.local:9444"
		},
	]
	_validRaftPeers: true & (len([
		for v in _flags["raft-peers"].vals
		let _peers = strings.Split(v, ",")
		let _matchedExpected = [
			for exp in _expectedRaftPeers
			if list.Contains(_peers, exp) {exp},
		]
		if len(_peers) == spec.replicas && len(_matchedExpected) == spec.replicas {true},
	]) == 1)

	// Raft peer CA (/etc/rcn/tls/ca.crt) and offline client mTLS CA
	// (/etc/rcn/client-ca/ca.crt) must remain distinct paths.
	_distinctClientAndRaftCA: true & (len([
		for r in _flags["raft-tls-ca"].vals
		for c in _flags["tls-client-ca"].vals
		if r != c {true},
	]) == 1)

	// Require --compact-broadcast enabled exactly once (reject =false or duplicates).
	_compactBroadcastFlags: [
		for a in _c.args
		if a =~ "^--?compact-broadcast($|=)" {a},
	]
	_validCompactBroadcast: [
		for a in _compactBroadcastFlags
		if a =~ "^--?compact-broadcast(=true)?$" {a},
	]
	_requireCompactBroadcast: true & (len(_compactBroadcastFlags) == 1 && len(_validCompactBroadcast) == 1)

	// Forbid static --raft-id / -raft-id in args so coord-entrypoint.sh
	// always derives the per-ordinal Raft ID from POD_NAME/hostname.
	_raftIDFlags: [
		for a in _c.args
		if a =~ "^--?raft-id($|=)" {a},
	]
	_forbidRaftID: true & (len(_raftIDFlags) == 0)

	// Require exactly one writable RWO PVC mount at /var/lib/rcn with no nested
	// or shadowing mounts underneath /var/lib/rcn.
	_rcnDataMounts: [
		for m in _c.volumeMounts
		if m.mountPath =~ "^/var/lib/rcn(/|$)" {m},
	]
	_rcnDataExactRWOMounts: [
		for m in _rcnDataMounts
		if m.mountPath == "/var/lib/rcn"
		if _rwoPVCs[m.name] != _|_ {m},
	]
	_rcnDataReadOnlyMounts: [
		for m in _rcnDataMounts
		if m.readOnly != _|_
		if m.readOnly == true {m},
	]
	_hasRcnDataRwoPVC: true & (
				len(_rcnDataMounts) == 1 &&
		len(_rcnDataExactRWOMounts) == 1 &&
		len(_rcnDataReadOnlyMounts) == 0)

	// Exactly 1 Secret volume (rcn-coord-signing-key, defaultMode 0400 via
	// #SecretVolumeSource). Blocks mounting rcn-raft-ca-keypair or any extra Secret.
	_allSecretVols: [
		for v in _podSpec.volumes
		if v.secret != _|_ {v},
	]
	_allowedCoordSecretVols: [
		for v in _allSecretVols
		if v.secret.secretName == "rcn-coord-signing-key" {v},
	]
	_exactOneCoordSecretVol: true & (len(_allSecretVols) == 1 && len(_allowedCoordSecretVols) == 1)

	// Exactly 1 CSI volume (csi.cert-manager.io, readOnly: true via #CSIVolumeSource).
	_allCSIVols: [
		for v in _podSpec.volumes
		if v.csi != _|_ {v},
	]
	_exactOneCoordCSIVol: true & (len(_allCSIVols) == 1)

	// Mandatory ConfigMap volume for the isolated offline endpoint mTLS client CA.
	_clientCAConfigMapVols: [
		for v in _podSpec.volumes
		if v.configMap != _|_
		if v.configMap.name == "rcn-coord-client-ca" {v},
	]
	_hasClientCAConfigMapVol: true & (len(_clientCAConfigMapVols) == 1)

	// Signing keys (/etc/rcn/keys), per-pod cert-manager CSI TLS (/etc/rcn/tls),
	// and offline endpoint mTLS client CA (/etc/rcn/client-ca) MUST be mounted
	// readOnly from their exact distinct backing volumes, with no nested or
	// shadowing mounts underneath any directory.
	_keysDirMounts: [
		for m in _c.volumeMounts
		if m.mountPath =~ "^/etc/rcn/keys(/|$)" {m},
	]
	_tlsDirMounts: [
		for m in _c.volumeMounts
		if m.mountPath =~ "^/etc/rcn/tls(/|$)" {m},
	]
	_clientCADirMounts: [
		for m in _c.volumeMounts
		if m.mountPath =~ "^/etc/rcn/client-ca(/|$)" {m},
	]
	_keysExactMounts: [
		for m in _keysDirMounts
		if m.mountPath == "/etc/rcn/keys"
		if m.subPath == _|_
		if m.readOnly != _|_
		if m.readOnly == true
		if _secretNameByVol[m.name] != _|_
		if _secretNameByVol[m.name] == "rcn-coord-signing-key" {m},
	]
	_tlsExactMounts: [
		for m in _tlsDirMounts
		if m.mountPath == "/etc/rcn/tls"
		if m.subPath == _|_
		if m.readOnly != _|_
		if m.readOnly == true
		if _csiDriverByVol[m.name] != _|_
		if _csiDriverByVol[m.name] == "csi.cert-manager.io" {m},
	]
	_clientCAExactMounts: [
		for m in _clientCADirMounts
		if m.mountPath == "/etc/rcn/client-ca"
		if m.subPath == _|_
		if m.readOnly != _|_
		if m.readOnly == true
		if _configMapNameByVol[m.name] != _|_
		if _configMapNameByVol[m.name] == "rcn-coord-client-ca" {m},
	]
	_validCoordCryptoMounts: true & (
		len(_keysDirMounts) == 1 &&
		len(_tlsDirMounts) == 1 &&
		len(_clientCADirMounts) == 1 &&
		len(_keysExactMounts) == 1 &&
		len(_tlsExactMounts) == 1 &&
		len(_clientCAExactMounts) == 1 &&
		len([
			for km in _keysExactMounts
			for tm in _tlsExactMounts
			for cm in _clientCAExactMounts
			if km.name != tm.name && km.name != cm.name && tm.name != cm.name {true},
		]) == 1)
}

#StatefulSet: {
	apiVersion!: "apps/v1"
	kind!:       "StatefulSet"
	metadata!:   #NamespacedMetadata
	spec!: {
		replicas!:            int & >=1
		serviceName!:         #DNS1123Label
		podManagementPolicy?: "OrderedReady" | "Parallel"
		updateStrategy?: {
			type!: "RollingUpdate" | "OnDelete"
			rollingUpdate?: {
				partition?: int & >=0
			}
		}
		selector!: #LabelSelector
		template!: #PodTemplateSpec
		volumeClaimTemplates?: [...#PersistentVolumeClaimTemplate]
	}

	// Relay workloads MUST be deployed as a Deployment, never a StatefulSet.
	metadata!: {
		name!: !~"(?i)relay"
		labels?: {
			[string]: !~"(?i)relay"
		}
	}
	spec!: {
		serviceName!: !~"(?i)relay"
		template!: {
			metadata!: labels!: {
				[string]: !~"(?i)relay"
			}
			spec!: {
				containers!: [...{
					name!:  !~"(?i)relay"
					image!: !~"(?i)relay"
				}]
				initContainers?: [...{
					name!:  !~"(?i)relay"
					image!: !~"(?i)relay"
				}]
			}
		}
	}

	// In namespace rcn, the ONLY permitted StatefulSet is the coordinator quorum.
	#CoordStatefulSetInvariants
}

#RelayZeroKeyIsolation: {
	let _podSpec = spec.template.spec
	let _c = _podSpec.containers[0]

	_noPathTraversal: !~"\\.\\." & !~"//" & !~"/\\.((/|$))"
	_noEnvExpand:     !~"\\$\\("
	_absStaticPath:   string & =~"^/\\S+$" & _noPathTraversal & _noEnvExpand

	_cmVols: {
		if _podSpec.volumes != _|_ {
			for v in _podSpec.volumes if v.configMap != _|_ {
				(v.name): true
			}
		}
	}

	_relayContainerPort: {
		name!:          "wg-relay"
		containerPort!: 51820
		protocol!:      "UDP"
		hostPort?:      _|_
	} | {
		name!:          "stun"
		containerPort!: 3478
		protocol!:      "UDP"
		hostPort?:      _|_
	} | {
		name!:          "metrics"
		containerPort!: 9090
		protocol!:      "TCP"
		hostPort?:      _|_
	}

	_relayContainerCheck: {
		image!:   #OfficialRelayImage
		command?: _|_
		ports!: [_relayContainerPort, ..._relayContainerPort]
		args!: [string, ...string]
		// Forbid arbitrary env / envFrom on relay containers (blocks SSL_CERT_FILE,
		// GODEBUG, LD_PRELOAD, etc., as well as secret injection).
		env?:     _|_
		envFrom?: _|_
		// Every configMap mount on a relay MUST be readOnly: true.
		volumeMounts!: [#VolumeMount, ...#VolumeMount]
		volumeMounts!: [...{
			name!:      #DNS1123Label
			mountPath!: _noPathTraversal
			if _cmVols[name] != _|_ {
				readOnly!: true
			}
		}]
	}

	metadata!: name!: #DNS1123Label

	spec!: {
		selector!: {
			matchLabels!: {
				"app.kubernetes.io/name"!:     "relay"
				"app.kubernetes.io/instance"!: metadata.name
			}
			matchExpressions?: _|_
		}
		template!: {
			metadata!: labels!: {
				"app.kubernetes.io/name"!:      "relay"
				"app.kubernetes.io/component"!: "relay"
				[string]:                       string
			}
			spec!: {
				// Every volume MUST be configMap or emptyDir; Secret volumes are forbidden.
				volumes!: [#RelayVolume, ...#RelayVolume]
				containers!: [_relayContainerCheck]
				initContainers?: _|_
			}
		}
	}

	_selectorMatchesTemplate: true & (len([
		for k, v in spec.selector.matchLabels
		if v == "" {k},
		for k, v in spec.selector.matchLabels
		if spec.template.metadata.labels[k] == _|_ {k},
		for k, v in spec.selector.matchLabels
		if spec.template.metadata.labels[k] != _|_
		if spec.template.metadata.labels[k] != v {k},
	]) == 0)

	_noInitContainers: true & (_podSpec.initContainers == _|_)
	_singleContainer:  true & (len(_podSpec.containers) == 1)

	_relayPortNames: {
		for p in _c.ports {
			(p.name): true
		}
	}
	_uniqueRelayPorts: true & (len(_relayPortNames) == len(_c.ports))
	_hasRelayWGPort: true & (len([for p in _c.ports if p.name == "wg-relay" {p}]) == 1)

	// Enforce strict canonical Go flag grammar on relay args using the exact
	// allowlist of production relay flags (rejecting --allow-unauthenticated-peers,
	// --coord-insecure, unknown flags, duplicates, flag terminators, positional
	// tokens, empty inline values except --stun-listen=, and bare flags swallowing
	// subsequent flags or empty values).
	_relayAllowedFlagNames: "listen|stun-listen|metrics-listen|coord-addr|coord-pub-file|coord-tls-ca|coord-tls-server-name|peer-ttl|max-peers"
	_relayInlineFlagRE:     "^--?(" + _relayAllowedFlagNames + ")=.+$"
	_relayEmptyOKInlineRE:  "^--?stun-listen=$"
	_relayBareFlagRE:       "^--?(" + _relayAllowedFlagNames + ")$"
	_forbiddenRelayArgs: [
		for a in _c.args
		if a == "" || a == "-" || a == "--" || a =~ "^--?(allow-unauthenticated-peers|coord-insecure)($|=)" {a},
	]
	_noForbiddenRelayArgs: true & (len(_forbiddenRelayArgs) == 0)
	_invalidRelayArgs: [
		for a in _c.args
		if a == "" {a},
		for a in _c.args
		if a =~ "^-"
		if !(a =~ _relayInlineFlagRE) && !(a =~ _relayEmptyOKInlineRE) && !(a =~ _relayBareFlagRE) {a},
		for i, a in _c.args
		if a =~ _relayBareFlagRE
		if i+1 == len(_c.args) {a},
		for i, a in _c.args
		if a =~ _relayBareFlagRE
		if i+1 < len(_c.args)
		if _c.args[i+1] == "" || _c.args[i+1] =~ "^-" {a},
		for i, a in _c.args
		if a != "" && !(a =~ "^-")
		if i == 0 {a},
		for i, a in _c.args
		if a != "" && !(a =~ "^-")
		if i > 0
		if !(_c.args[i-1] =~ _relayBareFlagRE) {a},
	]
	_canonicalRelayArgs: true & (len(_invalidRelayArgs) == 0)

	// Reject duplicate flags across all relay args (regardless of single/double dash or inline form).
	_relayFlagTokens: [
		for a in _c.args
		if a =~ "^-" {a},
	]
	_relayFlagNamesSeen: {
		for a in _relayFlagTokens {
			(strings.TrimPrefix(strings.TrimPrefix(strings.SplitN(a, "=", 2)[0], "--"), "-")): true
		}
	}
	_noDuplicateRelayFlags: true & (len(_relayFlagNamesSeen) == len(_relayFlagTokens))

	// Constrain --listen (when present) to match mandatory containerPort 51820,
	// --stun-listen (when present) to match containerPort 3478 or "" (disabled),
	// require --coord-addr exactly once pointing strictly to the in-cluster
	// coordinator gRPC service on TCP 9443 (consistent with relay-network-policy),
	// and require --coord-pub-file and --coord-tls-ca exactly once with valid
	// static absolute paths backed by readOnly: true ConfigMap volumeMounts
	// (not emptyDir or unmounted paths, and not shadowed by any non-ConfigMap/writable mount).
	_coordAddrHostPort: "coord-public.rcn.svc.cluster.local:9443" | "coord-public.rcn.svc:9443" | "coord-public:9443"
	_relayFlags: {
		"listen": {
			all: [
				for a in _c.args
				if a =~ "^--?listen($|=)" {a},
			]
			vals: [
				for a in _c.args
				if a =~ "^--?listen=" {strings.SplitN(a, "=", 2)[1]},
				for i, a in _c.args
				if a =~ "^--?listen$"
				if i+1 < len(_c.args) {_c.args[i+1]},
			]
			atMostOne: true & (len(all) <= 1 && len(vals) == len(all))
			vals: [...(string & =~"^(0\\.0\\.0\\.0)?:51820$")]
		}
		"stun-listen": {
			all: [
				for a in _c.args
				if a =~ "^--?stun-listen($|=)" {a},
			]
			vals: [
				for a in _c.args
				if a =~ "^--?stun-listen=" {strings.SplitN(a, "=", 2)[1]},
				for i, a in _c.args
				if a =~ "^--?stun-listen$"
				if i+1 < len(_c.args) {_c.args[i+1]},
			]
			atMostOne: true & (len(all) <= 1 && len(vals) == len(all))
			vals: [...(string & =~"^(0\\.0\\.0\\.0)?:3478$|^$")]
		}
		"metrics-listen": {
			all: [
				for a in _c.args
				if a =~ "^--?metrics-listen($|=)" {a},
			]
			vals: [
				for a in _c.args
				if a =~ "^--?metrics-listen=" {strings.SplitN(a, "=", 2)[1]},
				for i, a in _c.args
				if a =~ "^--?metrics-listen$"
				if i+1 < len(_c.args) {_c.args[i+1]},
			]
			atMostOne: true & (len(all) <= 1 && len(vals) == len(all))
			vals: [...(string & =~"^(0\\.0\\.0\\.0)?:9090$")]
		}
		"coord-addr": {
			all: [
				for a in _c.args
				if a =~ "^--?coord-addr($|=)" {a},
			]
			vals: [
				for a in _c.args
				if a =~ "^--?coord-addr=" {strings.SplitN(a, "=", 2)[1]},
				for i, a in _c.args
				if a =~ "^--?coord-addr$"
				if i+1 < len(_c.args) {_c.args[i+1]},
			]
			exactOne: true & (len(all) == 1 && len(vals) == 1)
			vals: [_coordAddrHostPort]
		}
		for name in [
			"coord-pub-file",
			"coord-tls-ca",
		] {
			(name): {
				all: [
					for a in _c.args
					if a =~ ("^--?" + name + "($|=)") {a},
				]
				vals: [
					for a in _c.args
					if a =~ ("^--?" + name + "=") {strings.SplitN(a, "=", 2)[1]},
					for i, a in _c.args
					if a =~ ("^--?" + name + "$")
					if i+1 < len(_c.args) {_c.args[i+1]},
				]
				exactOne: true & (len(all) == 1 && len(vals) == 1)
				_backedByReadOnlyCM: true & (len([
					for v in vals
					let _roCMMounts = [
						for m in _c.volumeMounts
						if _cmVols[m.name] != _|_
						if m.readOnly != _|_
						if m.readOnly == true
						if m.subPath != _|_
						if v == m.mountPath || v == strings.TrimSuffix(m.mountPath, "/") {m},
						for m in _c.volumeMounts
						if _cmVols[m.name] != _|_
						if m.readOnly != _|_
						if m.readOnly == true
						if m.subPath == _|_
						if m.mountPath != "/"
						if strings.HasPrefix(v, strings.TrimSuffix(m.mountPath, "/")+"/") {m},
					]
					let _shadowingMounts = [
						for m in _c.volumeMounts
						if _cmVols[m.name] == _|_
						if v == m.mountPath || v == strings.TrimSuffix(m.mountPath, "/") || strings.HasPrefix(v, strings.TrimSuffix(m.mountPath, "/")+"/") {m},
						for m in _c.volumeMounts
						if m.readOnly == _|_
						if v == m.mountPath || v == strings.TrimSuffix(m.mountPath, "/") || strings.HasPrefix(v, strings.TrimSuffix(m.mountPath, "/")+"/") {m},
						for m in _c.volumeMounts
						if m.readOnly != _|_
						if m.readOnly != true
						if v == m.mountPath || v == strings.TrimSuffix(m.mountPath, "/") || strings.HasPrefix(v, strings.TrimSuffix(m.mountPath, "/")+"/") {m},
					]
					if len(_roCMMounts) > 0 && len(_shadowingMounts) == 0 {true},
				]) == 1)
			}
		}

		"coord-pub-file": vals: [_absStaticPath]
		"coord-tls-ca": vals: [_absStaticPath]
	}
}

#Deployment: {
	apiVersion!: "apps/v1"
	kind!:       "Deployment"
	metadata!:   #NamespacedMetadata
	spec!: {
		replicas!: int & >=1
		strategy?: {
			type!: "RollingUpdate" | "Recreate"
		}
		selector!: #LabelSelector
		template!: #PodTemplateSpec
	}

	// Coordinator workloads MUST be deployed as a StatefulSet, never a Deployment.
	metadata!: {
		name!: !~"(?i)coord"
		labels?: {
			"app.kubernetes.io/name"?:      !~"(?i)coord"
			"app.kubernetes.io/component"?: !~"(?i)coord"
			[string]:                       string
		}
	}
	spec!: template!: {
		metadata!: labels!: {
			"app.kubernetes.io/name"?:      !~"(?i)coord"
			"app.kubernetes.io/component"?: !~"(?i)coord"
			[string]:                       string
		}
		spec!: {
			containers!: [...{
				name!:  !~"(?i)coord"
				image!: !~"(?i)coord"
			}]
			volumes?: [...#RelayVolume]
		}
	}

	// In namespace rcn, every Deployment MUST be a zero-Secret blind relay.
	#RelayZeroKeyIsolation
}

#Service: {
	apiVersion!: "v1"
	kind!:       "Service"
	metadata!: #NamespacedMetadata & {
		name!: "coord-headless" | "coord-internal" | "coord-public" | (#DNS1123Label & =~"^relay-")
	}
	spec!: {
		if metadata.name == "coord-headless" {
			type?:                     "ClusterIP"
			clusterIP!:                "None"
			publishNotReadyAddresses!: true
			selector!: {
				"app.kubernetes.io/name"!: "coord"
			}
			ports!: [{
				name?:       #DNS1123Label
				port!:       9444
				targetPort!: "raft" | 9444
				protocol!:   "TCP"
			}]
		}
		if metadata.name == "coord-internal" {
			type!: "ClusterIP"
			selector!: {
				"app.kubernetes.io/name"!: "coord"
			}
			_coordInternalPort: {
				name!:       #DNS1123Label
				port!:       53
				targetPort!: "dns"
				protocol!:   "UDP"
			} | {
				name!:       #DNS1123Label
				port!:       9090
				targetPort!: "metrics"
				protocol!:   "TCP"
			}
			ports!: [_coordInternalPort, ..._coordInternalPort]
			_hasCoordInternalDNS: true & (len([for p in ports if p.port == 53 {p}]) == 1)
			_atMostOneCoordInternalMetrics: true & (len([for p in ports if p.port == 9090 {p}]) <= 1)
			_coordInternalPortNames: {
				for p in ports {
					(p.name): true
				}
			}
			_uniqueCoordInternalPorts: true & (len(_coordInternalPortNames) == len(ports))
		}
		if metadata.name == "coord-public" {
			type!:                  "LoadBalancer"
			externalTrafficPolicy!: "Local"
			selector!: {
				"app.kubernetes.io/name"!: "coord"
			}
			_coordPublicPort: {
				name!:       #DNS1123Label
				port!:       9443
				targetPort!: "grpc-tls"
				protocol!:   "TCP"
			} | {
				name!:       #DNS1123Label
				port!:       3478
				targetPort!: "stun"
				protocol!:   "UDP"
			}
			ports!: [_coordPublicPort, _coordPublicPort]
			_hasGRPC: true & (len([for p in ports if p.port == 9443 {p}]) == 1)
			_hasSTUN: true & (len([for p in ports if p.port == 3478 {p}]) == 1)
			_coordPublicPortNames: {
				for p in ports {
					(p.name): true
				}
			}
			_uniqueCoordPublicPorts: true & (len(_coordPublicPortNames) == len(ports))
		}
		if metadata.name == "relay-metrics" {
			type!:                  "ClusterIP"
			externalTrafficPolicy?: _|_
			selector!: {
				"app.kubernetes.io/name"!: "relay"
			}
			ports!: [{
				name?:       #DNS1123Label
				port!:       9090
				targetPort!: "metrics"
				protocol!:   "TCP"
			}]
		}
		if metadata.name =~ "^relay-" && metadata.name != "relay-metrics" {
			type?: "ClusterIP" | "NodePort" | "LoadBalancer"
			if type != _|_ {
				if type == "LoadBalancer" {
					externalTrafficPolicy!: "Local"
				}
				if type == "NodePort" {
					externalTrafficPolicy?: "Local" | "Cluster"
				}
				if type == "ClusterIP" {
					externalTrafficPolicy?: _|_
				}
			}
			if type == _|_ {
				externalTrafficPolicy?: _|_
			}
			selector!: {
				"app.kubernetes.io/name"!:      "relay"
				"app.kubernetes.io/instance"?:  #DNS1123Label
				"app.kubernetes.io/component"?: "relay"
			}
			_relayPort: {
				name?:       #DNS1123Label
				port!:       51820
				targetPort!: "wg-relay" | 51820
				protocol!:   "UDP"
			} | {
				name?:       #DNS1123Label
				port!:       3478
				targetPort!: "stun" | 3478
				protocol!:   "UDP"
			}
			ports!: [_relayPort, ..._relayPort]
			_hasRelayServiceWGPort: true & (len([for p in ports if p.port == 51820 {p}]) == 1)
			_atMostOneRelayServiceSTUNPort: true & (len([for p in ports if p.port == 3478 {p}]) <= 1)
			_relayServicePortKeys: {
				for p in ports {
					"\(p.port)/\(p.protocol)": true
				}
			}
			_relayServicePortNames: {
				for p in ports if p.name != _|_ {
					(p.name): true
				}
			}
			_namedRelayServicePorts: [
				for p in ports if p.name != _|_ {p},
			]
			_uniqueRelayServicePorts: true & (
							len(_relayServicePortKeys) == len(ports) &&
				len(_relayServicePortNames) == len(_namedRelayServicePorts) &&
				(len(ports) <= 1 || len(_namedRelayServicePorts) == len(ports)))
		}
	}
}

#PodDisruptionBudget: {
	apiVersion!: "policy/v1"
	kind!:       "PodDisruptionBudget"
	metadata!: #NamespacedMetadata & {
		name!: "coord-pdb"
	}
	spec!: {
		// Never break 2/3 Raft quorum during voluntary disruptions.
		minAvailable!:   int & >=2
		maxUnavailable?: _|_
		selector!: {
			matchLabels!: {
				"app.kubernetes.io/name"!: "coord"
			}
			matchExpressions?: _|_
		}
	}
}

#ConfigMap: {
	apiVersion!: "v1"
	kind!:       "ConfigMap"
	metadata!:   #NamespacedMetadata
	data?: [string]:       string
	binaryData?: [string]: string
	if metadata.name == "rcn-prometheus-config" {
		data!: {
			"scrape_configs.yml"!: string & !=""
			"alerts.yml"!:         string & !=""
			[string]:              string
		}
	}
}

#Secret: {
	apiVersion!: "v1"
	kind!:       "Secret"
	metadata!:   #NamespacedMetadata
	type?:       "Opaque" | "kubernetes.io/tls"
	data?: [string]:       string
	stringData?: [string]: string
}

#IPBlock: {
	cidr!: net.IPCIDR & =~"\\." & !~":"
	except?: [...(net.IPCIDR & =~"\\." & !~":")]
} | {
	cidr!: net.IPCIDR & =~":"
	except?: [...(net.IPCIDR & =~":")]
}

#NetworkPolicyPeer: {
	ipBlock?:           #IPBlock
	podSelector?:       #LabelSelector
	namespaceSelector?: #LabelSelector

	if ipBlock != _|_ {
		podSelector?:       _|_
		namespaceSelector?: _|_
	}
	if podSelector != _|_ || namespaceSelector != _|_ {
		ipBlock?: _|_
	}
	_hasPeerField: true & (ipBlock != _|_ || podSelector != _|_ || namespaceSelector != _|_)
}

#CoordPodPeer: {
	podSelector!: {
		matchLabels!: {
			"app.kubernetes.io/component"!: "coord"
		}
		matchExpressions?: _|_
	}
	namespaceSelector?: _|_
	ipBlock?:           _|_
}

#InNamespacePodPeer: {
	podSelector!:       #LabelSelector
	namespaceSelector?: _|_
	ipBlock?:           _|_
}

#KubeSystemNamespacePeer: {
	namespaceSelector!: {
		matchLabels!: {
			"kubernetes.io/metadata.name"!: "kube-system"
		}
		matchExpressions?: _|_
	}
	podSelector?: #LabelSelector
	ipBlock?:     _|_
}

#MetricsScraperPeer: {
	namespaceSelector?: {
		matchLabels!: {
			"kubernetes.io/metadata.name"!: "monitoring"
		}
		matchExpressions?: _|_
	}
	podSelector?: #LabelSelector
	ipBlock?:     _|_

	_hasSelector: true & (namespaceSelector != _|_ || podSelector != _|_)
}

#CoordMgmtIPBlockPeer: {
	ipBlock!: #IPBlock & {
		cidr!: "10.253.0.0/16"
	}
	podSelector?:       _|_
	namespaceSelector?: _|_
}

#RelayUDPIPBlockPeer: {
	ipBlock!: #IPBlock & ({
		cidr!: "0.0.0.0/0"
		except!: [
			net.IPCIDR & =~"\\." & !~":",
			...net.IPCIDR & =~"\\." & !~":",
		]
		_blocksLinkLocal:   true & list.Contains(except, "169.254.0.0/16")
		_blocksRFC1918_10:  true & list.Contains(except, "10.0.0.0/8")
		_blocksRFC1918_172: true & list.Contains(except, "172.16.0.0/12")
		_blocksRFC1918_192: true & list.Contains(except, "192.168.0.0/16")
		_blocksLoopback:    true & list.Contains(except, "127.0.0.0/8")
		_blocksThisNet:     true & list.Contains(except, "0.0.0.0/8")
		_blocksCGNAT:       true & list.Contains(except, "100.64.0.0/10")
		_blocksMulticast:   true & list.Contains(except, "224.0.0.0/4")
		_blocksReserved:    true & list.Contains(except, "240.0.0.0/4")
	} | {
		cidr!: "::/0"
		except!: [
			net.IPCIDR & =~":",
			...net.IPCIDR & =~":",
		]
		_blocksLinkLocal6:      true & list.Contains(except, "fe80::/10")
		_blocksULA6:            true & list.Contains(except, "fc00::/7")
		_blocksLoopback6:       true & list.Contains(except, "::1/128")
		_blocksMetadata6:       true & list.Contains(except, "fd00:ec2::254/128")
		_blocksIPv4Mapped6:     true & list.Contains(except, "::ffff:0:0/96")
		_blocksIPv4Translated6: true & list.Contains(except, "::ffff:0:0:0/96")
		_blocksNAT64:           true & list.Contains(except, "64:ff9b::/96")
		_blocksNAT64Local:      true & list.Contains(except, "64:ff9b:1::/48")
		_blocksUnspecified6:    true & list.Contains(except, "::/128")
		_blocksMulticast6:      true & list.Contains(except, "ff00::/8")
		_blocks6to4:            true & list.Contains(except, "2002::/16")
		_blocksTeredo:          true & list.Contains(except, "2001::/32")
		_blocksIPv4Compatible6: true & list.Contains(except, "::/96")
		_blocksSiteLocal6:      true & list.Contains(except, "fec0::/10")
	})
	podSelector?:       _|_
	namespaceSelector?: _|_
}

#CoordIngressRule: {
	// Raft consensus mTLS strictly from coord pods on 9444/TCP.
	from!: [#CoordPodPeer, ...#CoordPodPeer]
	ports!: [{
		protocol!: "TCP"
		port!:     9444
		endPort?:  _|_
	}, ...{
		protocol!: "TCP"
		port!:     9444
		endPort?:  _|_
	}]
} | {
	// Public gRPC mTLS (9443/TCP) and STUN (3478/UDP).
	from?: [#NetworkPolicyPeer, ...#NetworkPolicyPeer]
	_pubPort: {
		protocol!: "TCP"
		port!:     9443
		endPort?:  _|_
	} | {
		protocol!: "UDP"
		port!:     3478
		endPort?:  _|_
	}
	ports!: [_pubPort, ..._pubPort]
} | {
	// Internal RCN DNS strictly from in-namespace pods on 5353/UDP.
	from!: [#InNamespacePodPeer, ...#InNamespacePodPeer]
	ports!: [{
		protocol!: "UDP"
		port!:     5353
		endPort?:  _|_
	}, ...{
		protocol!: "UDP"
		port!:     5353
		endPort?:  _|_
	}]
} | {
	// Internal Prometheus metrics scrapes strictly from monitoring namespace or in-namespace pods on 9090/TCP.
	from!: [#MetricsScraperPeer, ...#MetricsScraperPeer]
	ports!: [{
		protocol!: "TCP"
		port!:     9090
		endPort?:  _|_
	}, ...{
		protocol!: "TCP"
		port!:     9090
		endPort?:  _|_
	}]
}

#CoordEgressRule: {
	// Raft consensus mTLS strictly to coord pods on 9444/TCP.
	to!: [#CoordPodPeer, ...#CoordPodPeer]
	ports!: [{
		protocol!: "TCP"
		port!:     9444
		endPort?:  _|_
	}, ...{
		protocol!: "TCP"
		port!:     9444
		endPort?:  _|_
	}]
} | {
	// Cluster DNS strictly to kube-system on 53/{UDP,TCP}.
	to!: [#KubeSystemNamespacePeer, ...#KubeSystemNamespacePeer]
	_dnsPort: {
		protocol!: "UDP" | "TCP"
		port!:     53
		endPort?:  _|_
	}
	ports!: [_dnsPort, ..._dnsPort]
} | {
	// Reaper OpenMetrics scrapes (80/TCP) & delegated DNS sync (53/UDP) strictly to 10.253.0.0/16.
	to!: [#CoordMgmtIPBlockPeer, ...#CoordMgmtIPBlockPeer]
	_mgmtPort: {
		protocol!: "TCP"
		port!:     80
		endPort?:  _|_
	} | {
		protocol!: "UDP"
		port!:     53
		endPort?:  _|_
	}
	ports!: [_mgmtPort, ..._mgmtPort]
}

#RelayIngressRule: {
	from?: [#NetworkPolicyPeer, ...#NetworkPolicyPeer]
	_relayInPort: {
		protocol!: "UDP"
		port!:     51820
		endPort?:  _|_
	} | {
		protocol!: "UDP"
		port!:     3478
		endPort?:  _|_
	}
	ports!: [_relayInPort, ..._relayInPort]
} | {
	// Internal Prometheus metrics scrapes strictly from monitoring namespace or in-namespace pods on 9090/TCP.
	from!: [#MetricsScraperPeer, ...#MetricsScraperPeer]
	ports!: [{
		protocol!: "TCP"
		port!:     9090
		endPort?:  _|_
	}, ...{
		protocol!: "TCP"
		port!:     9090
		endPort?:  _|_
	}]
}

#RelayEgressRule: {
	// Allowlist sync strictly to coord pods on 9443/TCP.
	to!: [#CoordPodPeer, ...#CoordPodPeer]
	ports!: [{
		protocol!: "TCP"
		port!:     9443
		endPort?:  _|_
	}, ...{
		protocol!: "TCP"
		port!:     9443
		endPort?:  _|_
	}]
} | {
	// Cluster DNS strictly to kube-system on 53/{UDP,TCP}.
	to!: [#KubeSystemNamespacePeer, ...#KubeSystemNamespacePeer]
	_dnsPort: {
		protocol!: "UDP" | "TCP"
		port!:     53
		endPort?:  _|_
	}
	ports!: [_dnsPort, ..._dnsPort]
} | {
	// Blind UDP relay forwarding & STUN replies via ipBlock excluding private/loopback/link-local/metadata CIDRs.
	to!: [#RelayUDPIPBlockPeer, ...#RelayUDPIPBlockPeer]
	_udpPort: {
		protocol!: "UDP"
		port?:     (int & >=1 & <=65535) | #DNS1123Label
		if port == _|_ {
			endPort?: _|_
		}
		if port != _|_ {
			if (port & int) != _|_ {
				endPort?: int & >=port & <=65535
			}
			if (port & string) != _|_ {
				endPort?: _|_
			}
		}
	}
	ports!: [_udpPort, ..._udpPort]
}

#NetworkPolicy: {
	apiVersion!: "networking.k8s.io/v1"
	kind!:       "NetworkPolicy"
	metadata!: #NamespacedMetadata & {
		name!: "default-deny-all" | "coord-network-policy" | "relay-network-policy"
	}
	spec!: {
		policyTypes!: ["Ingress", "Egress"]
		if metadata.name == "default-deny-all" {
			podSelector!: {
				matchLabels?:      _|_
				matchExpressions?: _|_
			}
			ingress?: _|_
			egress?:  _|_
		}
		if metadata.name == "coord-network-policy" {
			podSelector!: {
				matchLabels!: {
					"app.kubernetes.io/component"!: "coord"
				}
				matchExpressions?: _|_
			}
			ingress!: [#CoordIngressRule, ...#CoordIngressRule]
			egress!: [#CoordEgressRule, ...#CoordEgressRule]
		}
		if metadata.name == "relay-network-policy" {
			podSelector!: {
				matchLabels!: {
					"app.kubernetes.io/component"!: "relay"
				}
				matchExpressions?: _|_
			}
			ingress!: [#RelayIngressRule, ...#RelayIngressRule]
			egress!: [#RelayEgressRule, ...#RelayEgressRule]
		}
	}
}

#CertManagerIssuer: {
	apiVersion!: "cert-manager.io/v1"
	kind!:       "Issuer"
	metadata!: #NamespacedMetadata & {
		name!: "rcn-raft-selfsigned" | "rcn-raft-ca"
	}
	spec!: {
		if metadata.name == "rcn-raft-selfsigned" {
			selfSigned!: {}
			ca?: _|_
		}
		if metadata.name == "rcn-raft-ca" {
			ca!: {
				secretName!: "rcn-raft-ca-keypair"
			}
			selfSigned?: _|_
		}
	}
}

#CertManagerCertificate: {
	apiVersion!: "cert-manager.io/v1"
	kind!:       "Certificate"
	metadata!: #NamespacedMetadata & {
		name!: "rcn-raft-ca"
	}
	spec!: {
		isCA!:                        true
		commonName!:                  string & !=""
		secretName!:                  "rcn-raft-ca-keypair"
		duration!:                    string & =~"^[1-9][0-9]*h$"
		renewBefore!:                 string & =~"^[1-9][0-9]*h$"
		_durationHours:               strconv.Atoi(strings.TrimSuffix(duration, "h"))
		_renewBeforeHours:            strconv.Atoi(strings.TrimSuffix(renewBefore, "h"))
		_renewBeforeLessThanDuration: true & (_renewBeforeHours < _durationHours)
		privateKey!: {
			algorithm!:      "ECDSA"
			size!:           384
			rotationPolicy!: "Never"
		}
		issuerRef!: {
			name!:  "rcn-raft-selfsigned"
			kind!:  "Issuer"
			group!: "cert-manager.io"
		}
	}
}

#Kustomization: {
	apiVersion!:    "kustomize.config.k8s.io/v1beta1"
	kind!:          "Kustomization"
	_localYAMLFile: string & =~"^[A-Za-z0-9][A-Za-z0-9._-]*\\.ya?ml$" & !~"\\.\\." & !~"(?i)\\.example\\.ya?ml$" & !~"(?i)^kustomization\\.ya?ml$"
	resources!: [_localYAMLFile, ..._localYAMLFile]
	_resourceNames: {
		for r in resources {
			(r): true
		}
	}
	_uniqueResources:  true & (len(_resourceNames) == len(resources))
	_hasNamespace:     true & list.Contains(resources, "namespace.yaml")
	_hasNetworkPolicy: true & list.Contains(resources, "networkpolicy.yaml")
	_hasCertManager:   true & list.Contains(resources, "cert-manager.yaml")
	_hasCoordPDB:      true & list.Contains(resources, "coord-pdb.yaml")
	_hasMonitoring:    true & list.Contains(resources, "monitoring.yaml")
	images?: [...{
		name!:    "ghcr.io/retrocompnet/coord" | "ghcr.io/retrocompnet/relay"
		newName?: name
		newTag?:  #SemverTag
		digest?:  _|_
	}]
	if images != _|_ {
		_imageNames: {
			for img in images {
				(img.name): true
			}
		}
		_uniqueImages: true & (len(_imageNames) == len(images))
	}
}

// ---------------------------------------------------------------------------
// 4. Top-Level Entrypoint (`cue vet -c -d '#Resource' rcn_k8s.cue <files...>`)
// ---------------------------------------------------------------------------

#Resource: {
	apiVersion!: string
	kind!:       "Namespace" | "StatefulSet" | "Deployment" | "Service" | "PodDisruptionBudget" | "ConfigMap" | "Secret" | "NetworkPolicy" | "Kustomization" | "Issuer" | "Certificate"

	if kind == "Namespace" {
		#Namespace
	}
	if kind == "StatefulSet" {
		#StatefulSet
	}
	if kind == "Deployment" {
		#Deployment
	}
	if kind == "Service" {
		#Service
	}
	if kind == "PodDisruptionBudget" {
		#PodDisruptionBudget
	}
	if kind == "ConfigMap" {
		#ConfigMap
	}
	if kind == "Secret" {
		#Secret
	}
	if kind == "NetworkPolicy" {
		#NetworkPolicy
	}
	if kind == "Kustomization" {
		#Kustomization
	}
	if kind == "Issuer" {
		#CertManagerIssuer
	}
	if kind == "Certificate" {
		#CertManagerCertificate
	}
}
