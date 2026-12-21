# Permissions and access

Use the least-privilege read-only access your organization allows. Exact role availability and organization policy vary, so have the project owner confirm access before collection.

Typical viewer roles to discuss with the owner:

- `roles/compute.viewer` for Compute Engine resources (instances, disks, addresses, snapshots)
- `roles/cloudsql.viewer` for Cloud SQL inventory
- `roles/container.viewer` for GKE inventory
- `roles/run.viewer` for Cloud Run inventory
- `roles/storage.objectViewer` is broader than bucket listing requires; prefer a custom or narrower role if your organization provides one
- Recommender viewer roles appropriate to the recommendation types being checked

Do not grant Owner or Editor merely to run this pack. Do not create or download a service-account key for a one-time review unless your organization's approved automation standard requires it.

The collector inherits the active `gcloud` identity. Before running it, the user should verify:

```bash
gcloud auth list
gcloud config get-value project
```

The collector still requires an explicit `--project`; it does not silently scan the configured project.
