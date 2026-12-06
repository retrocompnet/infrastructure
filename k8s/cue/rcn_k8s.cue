// Package rcnk8s defines CUE schema and security/Raft-quorum/zero-key policy
// validation for all Retrocomp Network (RCN) Kubernetes manifests.
//
// Usage:
//   cue vet -c -d '#Resource' rcn_k8s.cue ../namespace.yaml ../coord-*.yaml ../relay-*.yaml
//   kubectl kustomize .. | cue vet -c -d '#Resource' rcn_k8s.cue yaml: -
package rcnk8s

import "list"

// ---------------------------------------------------------------------------
// 1. Common Primitives & Universal Resource Hygiene
// ---------------------------------------------------------------------------

// Strict DNS-1123 lowercase label ([a-z0-9-]+, 1..63 chars, no leading/trailing hyphen).
#DNS1123Label: string & =~"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"

// Every container image must be pinned to a semver release tag (e.g. :v0.1.0),
// never :latest and never a raw commit SHA or untagged digest.
#SemverTag:   string & =~"^v[0-9]+\\.[0-9]+\\.[0-9]+([.-][0-9A-Za-z.-]+)?$"
#PinnedImage: string & =~"^[^:@]+:v[0-9]+\\.[0-9]+\\.[0-9]+([.-][0-9A-Za-z.-]+)?$"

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
		key:      string & !=""
		operator: "In" | "NotIn" | "Exists" | "DoesNotExist"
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
	requests: {
		cpu:    #CPUQuantity
		memory: #MemoryQuantity
	}
	limits: {
		cpu:    #CPUQuantity
		memory: #MemoryQuantity
	}
}

#Probe: {
	({tcpSocket: {port: (int & >=1 & <=65535) | #DNS1123Label, host?: string}} |
	{httpGet: {path: string & =~"^/", port: (int & >=1 & <=65535) | #DNS1123Label, scheme?: "HTTP" | "HTTPS", host?: string}} |
	{grpc: {port: int & >=1 & <=65535, service?: string}} |
	{exec: {command: [string & !="", ...string]}})
	initialDelaySeconds?: int & >=0
	periodSeconds?:       int & >=1
	timeoutSeconds?:      int & >=1
	successThreshold?:    int & >=1
	failureThreshold?:    int & >=1
}

#ContainerPort: {
	name?:         #DNS1123Label
	containerPort: int & >=1 & <=65535
	protocol?:     "TCP" | "UDP" | "SCTP"
	hostPort?:     int & >=1 & <=65535
}

#EnvVar: {
	name:   string & !=""
	value?: string
	valueFrom?: {
		fieldRef?: {fieldPath: string & !="", apiVersion?: string}
		resourceFieldRef?: {resource: string & !="", containerName?: string, divisor?: string}
		configMapKeyRef?: {name: #DNS1123Label, key: string & !="", optional?: bool}
		secretKeyRef?: {name: #DNS1123Label, key: string & !="", optional?: bool}
	}
}

#EnvFromSource: {
	prefix?: string
	configMapRef?: {name: #DNS1123Label, optional?: bool}
	secretRef?: {name: #DNS1123Label, optional?: bool}
}

#VolumeMount: {
	name:      #DNS1123Label
	mountPath: string & =~"^/"
	subPath?:  string & !=""
	readOnly?: bool
}

#Container: {
	name:             #DNS1123Label
	image:            #PinnedImage
	imagePullPolicy?: "Always" | "IfNotPresent" | "Never"
	command?: [...string]
	args?: [...string]
	env?: [...#EnvVar]
	envFrom?: [...#EnvFromSource]
	ports?: [...#ContainerPort]
	securityContext: #ContainerSecurityContext
	resources:       #Resources
	livenessProbe?:  #Probe
	readinessProbe?: #Probe
	startupProbe?:   #Probe
	volumeMounts?: [...#VolumeMount]
}

// Secret volumes MUST restrict file permissions to 0400 (256 decimal).
#SecretVolumeSource: {
	secretName!:  #DNS1123Label
	defaultMode!: 256 // 0400 octal
	optional?:    bool
	items?: [...{
		key:   string & !=""
		path:  string & !=""
		mode?: int & <=256 & >=0
	}]
}

#ConfigMapVolumeSource: {
	name:         #DNS1123Label
	defaultMode?: int & <=420 & >=0 // at most 0644 (420), e.g. 0444 (292)
	optional?:    bool
	items?: [...{
		key:   string & !=""
		path:  string & !=""
		mode?: int & <=420 & >=0
	}]
}

#EmptyDirVolumeSource: {
	medium?:    "" | "Memory"
	sizeLimit?: #MemoryQuantity
}

#Volume: {
	name:   #DNS1123Label
	secret: #SecretVolumeSource
} | {
	name:      #DNS1123Label
	configMap: #ConfigMapVolumeSource
} | {
	name:     #DNS1123Label
	emptyDir: #EmptyDirVolumeSource
}

// Blind Relay Zero-Key Isolation (Rocq `no_central_data_termination`):
// Relays hold ZERO private keys and may ONLY mount configMap or emptyDir volumes.
#RelayVolume: {
	name:      #DNS1123Label
	configMap: #ConfigMapVolumeSource
} | {
	name:     #DNS1123Label
	emptyDir: #EmptyDirVolumeSource
}

#PodAffinityTerm: {
	labelSelector?: #LabelSelector
	topologyKey:    string & !=""
	namespaces?: [...#DNS1123Label]
}

#WeightedPodAffinityTerm: {
	weight:          int & >=1 & <=100
	podAffinityTerm: #PodAffinityTerm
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

	// Collect all declared secret volume names to enforce readOnly mounts.
	_secretVols: {
		if volumes != _|_ {
			for v in volumes if v.secret != _|_ {
				(v.name): true
			}
		}
	}

	_checkedContainer: #Container & {
		volumeMounts?: [...{
			name: #DNS1123Label
			if _secretVols[name] != _|_ {
				readOnly!: true
			}
		}]
	}

	containers: [_checkedContainer, ..._checkedContainer]
	initContainers?: [..._checkedContainer]
}

#PodTemplateSpec: {
	metadata: {
		labels: #Labels
		annotations?: [string]: string
	}
	spec: #PodSpec
}

// ---------------------------------------------------------------------------
// 3. Kubernetes Resource Schemas & RCN Domain Invariants
// ---------------------------------------------------------------------------

#Namespace: {
	apiVersion: "v1"
	kind:       "Namespace"
	metadata: {
		name: "rcn"
		labels: {
			"app.kubernetes.io/part-of":          "rcn"
			"pod-security.kubernetes.io/enforce": "restricted"
			"pod-security.kubernetes.io/audit":   "restricted"
			"pod-security.kubernetes.io/warn":    "restricted"
			[string]:                             string
		}
		annotations?: [string]: string
	}
}

#PersistentVolumeClaimTemplate: {
	metadata: {
		name:    #DNS1123Label
		labels?: #Labels
		annotations?: [string]: string
	}
	spec: {
		accessModes: [string, ...string]
		storageClassName?: #DNS1123Label
		resources: {
			requests: {
				storage: #MemoryQuantity
			}
		}
	}
}

#StatefulSet: {
	apiVersion: "apps/v1"
	kind:       "StatefulSet"
	metadata:   #NamespacedMetadata
	spec: {
		replicas:             int & >=1
		serviceName:          #DNS1123Label
		podManagementPolicy?: "OrderedReady" | "Parallel"
		updateStrategy?: {
			type: "RollingUpdate" | "OnDelete"
			rollingUpdate?: {
				partition?: int & >=0
			}
		}
		selector: #LabelSelector
		template: #PodTemplateSpec
		volumeClaimTemplates?: [...#PersistentVolumeClaimTemplate]
	}

	// Coordinator Raft Quorum & HA Invariants (StatefulSet/coord)
	if metadata.name == "coord" {
		spec: {
			// Odd Raft consensus quorum (3 or 5 replicas).
			replicas!:    3 | 5
			serviceName!: "coord-headless"
			updateStrategy!: {
				type!: "RollingUpdate"
			}
			volumeClaimTemplates: [#PersistentVolumeClaimTemplate, ...#PersistentVolumeClaimTemplate]

			_rwoPVCs: {
				for pvc in volumeClaimTemplates
				if list.Contains(pvc.spec.accessModes, "ReadWriteOnce") {
					(pvc.metadata.name): true
				}
			}

			template: spec: {
				// Spread Raft voters across distinct nodes via kubernetes.io/hostname.
				affinity: podAntiAffinity: {
					preferredDuringSchedulingIgnoredDuringExecution?: [...#WeightedPodAffinityTerm]
					requiredDuringSchedulingIgnoredDuringExecution?: [...#PodAffinityTerm]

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

				containers: [...{
					name: #DNS1123Label
					if name == "coord" {
						livenessProbe:  #Probe
						readinessProbe: #Probe
						args:           list.Contains("--compact-broadcast") &
							list.Contains("--db-path") &
							list.Contains("--raft-wal-path") &
							list.Contains("--raft-peers") &
							list.Contains("--key-file") &
							list.Contains("--tls-cert") &
							list.Contains("--tls-key")
						volumeMounts: [...#VolumeMount]
						_hasRcnDataRwoPVC: true & (len([
							for m in volumeMounts
							if m.mountPath == "/var/lib/rcn" && _rwoPVCs[m.name] != _|_ {m},
						]) > 0)
					}
				}]

				_hasCoordContainer: true & (len([
					for c in containers if c.name == "coord" {c},
				]) > 0)
			}
		}
	}
}

#Deployment: {
	apiVersion: "apps/v1"
	kind:       "Deployment"
	metadata:   #NamespacedMetadata
	spec: {
		replicas: int & >=1
		strategy?: {
			type: "RollingUpdate" | "Recreate"
		}
		selector: #LabelSelector
		template: #PodTemplateSpec
	}

	// Blind Relay Zero-Key Isolation Invariant (Deployment/relay-*)
	if metadata.name =~ "^relay-" {
		spec: template: spec: {
			// Every volume MUST be configMap or emptyDir; Secret volumes are forbidden.
			volumes?: [...#RelayVolume]

			_cmVols: {
				if volumes != _|_ {
					for v in volumes if v.configMap != _|_ {
						(v.name): true
					}
				}
			}

			_relayContainerCheck: {
				// Prevent secret injection through env / envFrom as well.
				env?: [...{
					name:   string & !=""
					value?: string
					valueFrom?: {
						fieldRef?: {fieldPath: string & !="", apiVersion?: string}
						resourceFieldRef?: {resource: string & !="", containerName?: string, divisor?: string}
						configMapKeyRef?: {name: #DNS1123Label, key: string & !="", optional?: bool}
					}
				}]
				envFrom?: [...{
					prefix?: string
					configMapRef: {name: #DNS1123Label, optional?: bool}
				}]
				// Every configMap mount on a relay MUST be readOnly: true.
				volumeMounts?: [...{
					name: #DNS1123Label
					if _cmVols[name] != _|_ {
						readOnly!: true
					}
				}]
			}

			containers: [..._relayContainerCheck]
			initContainers?: [..._relayContainerCheck]
		}
	}
}

#ServicePort: {
	name?:       #DNS1123Label
	port:        int & >=1 & <=65535
	targetPort?: (int & >=1 & <=65535) | #DNS1123Label
	protocol?:   "TCP" | "UDP" | "SCTP"
}

#Service: {
	apiVersion: "v1"
	kind:       "Service"
	metadata:   #NamespacedMetadata
	spec: {
		type?:                     "ClusterIP" | "NodePort" | "LoadBalancer"
		clusterIP?:                "None" | string
		publishNotReadyAddresses?: bool
		selector:                  #Labels
		ports: [#ServicePort, ...#ServicePort]
	}

	// Coordinator Headless Service Invariant (Service/coord-headless)
	if metadata.name == "coord-headless" {
		spec: {
			clusterIP!:                "None"
			publishNotReadyAddresses!: true
		}
	}
}

#PodDisruptionBudget: {
	apiVersion: "policy/v1"
	kind:       "PodDisruptionBudget"
	metadata:   #NamespacedMetadata
	spec: {
		minAvailable?:   int & >=1
		maxUnavailable?: int & >=0
		selector:        #LabelSelector
	}

	// Coordinator Raft Quorum Protection Invariant (PodDisruptionBudget/coord-pdb)
	if metadata.name == "coord-pdb" {
		spec: {
			// Never break 2/3 Raft quorum during voluntary disruptions.
			minAvailable: int & >=2
			selector: matchLabels: "app.kubernetes.io/name": "coord"
		}
	}
}

#ConfigMap: {
	apiVersion: "v1"
	kind:       "ConfigMap"
	metadata:   #NamespacedMetadata
	data?: [string]:       string
	binaryData?: [string]: string
}

#Secret: {
	apiVersion: "v1"
	kind:       "Secret"
	metadata:   #NamespacedMetadata
	type?:      "Opaque" | "kubernetes.io/tls"
	data?: [string]:       string
	stringData?: [string]: string
}

#Kustomization: {
	apiVersion: "kustomize.config.k8s.io/v1beta1"
	kind:       "Kustomization"
	resources: [string & !="", ...string & !=""]
	images?: [...{
		name:     string & !=""
		newName?: string & !=""
		newTag?:  #SemverTag
	}]
}

// ---------------------------------------------------------------------------
// 4. Top-Level Entrypoint (`cue vet -c -d '#Resource' rcn_k8s.cue <files...>`)
// ---------------------------------------------------------------------------

#Resource: {
	apiVersion: string
	kind:       "Namespace" | "StatefulSet" | "Deployment" | "Service" | "PodDisruptionBudget" | "ConfigMap" | "Secret" | "Kustomization"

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
	if kind == "Kustomization" {
		#Kustomization
	}
}
