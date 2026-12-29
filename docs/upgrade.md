# Move from the group `strands.example.com`

Versions before 0.1.0 used the API group `strands.example.com`. The objects of that group do not
move by themselves, and the chart keeps the old CRDs. Each agent gets a new pod.

1. Export the objects: `kubectl get boxpolicies.strands.example.com -o yaml` and
   `kubectl get boxes.strands.example.com -A -o yaml`.
2. In the two files, replace `strands.example.com` with `box.strandsagents.com`, and remove
   `status`, `metadata.uid`, `metadata.resourceVersion`, `metadata.finalizers` and
   `metadata.ownerReferences`.
3. Delete the old Boxes, then the old BoxPolicies, while the old operator still runs. It removes
   their finalizers.
4. Upgrade the Helm release to this version with your values.
5. Delete the four old CRDs: `boxes`, `boxpolicies`, `boxreports` and `boxtests` of
   `strands.example.com`.
6. Apply the BoxPolicies, then the Boxes. A tool that reads the objects, such as Strands Fleet,
   needs its version for the new group at the same time.
