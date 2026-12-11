# Konflux Onboarding

Manifests for onboarding PQC proxy images into Konflux build pipeline.

## Prerequisites

1. Install the Konflux GitHub App on the `Amy-Ra-lph` org or repo
2. Get a tenant namespace on a Konflux cluster:
   - RHEL content: `kflux-rhel-p01` (private, VPN required)
   - Public default: `kflux-prd-rh02`
   - Request namespace: https://konflux.pages.redhat.com/docs/users/getting-started/getting-access.html
3. Log in: `oc login --web <CLUSTER_API_URL>`

## Apply

```bash
# Set your namespace
export NS=<your-namespace>

# Uncomment and set namespace in YAML files, then:
kubectl apply -n $NS -f application.yaml
kubectl apply -n $NS -f components.yaml
```

Konflux will open PRs in the GitHub repo adding `.tekton/` pipeline definitions.
Review and merge those PRs to activate builds.

## Build Args Gap

The sealed base images use `--build-arg IMAGE_TYPE=<type>` to differentiate
packages/services. Konflux Tekton pipelines need parameterization for this.
Options:
- Separate Containerfiles per image type (simplest)
- Tekton pipeline params in `.tekton/` PipelineRun definitions

## Notes

- These manifests build Tier 0 (unsigned base) images only
- Sealing (Secure Boot signing) is a customer-side operation
- Contact: rhartman (Slack) for Konflux onboarding help
- Docs: https://konflux.pages.redhat.com/docs/users/getting-started.html
