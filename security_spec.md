# Security Specification — OncoTrack 65

## 1. Data Invariants
1. **Least-Privilege Medical Staff Roles**: Every staff profile in `/users/{userId}` carries a single role (`admin`, `oncologist`, `nurse`, `analyst`, `viewer`) and `active` flag. Non-admin users cannot elevate their own role or reactivate a suspended account. Only the verified runtime owner email (`aadinathap@gmail.com` with `email_verified == true`) may bootstrap as `admin`.
2. **HIPAA Minimum-Necessary PHI Isolation**: De-identified clinical summaries live in `/patients/{patientId}`. Directly identifiable PHI (full name, DOB, contact notes, emergency contact) is isolated in `/patients/{patientId}/phi/demographics` and strictly forbidden to `analyst` and `viewer` roles.
3. **Referential Integrity**: An assessment under `/patients/{patientId}/assessments/{assessmentId}` cannot be created unless the parent `/patients/{patientId}` document exists and its `patientId` field matches the path variable.
4. **Immutable Authorship & Temporal Integrity**: `createdAt`, `ownerUid`, `assessorUid`, `actorUid`, and `patientId` cannot be altered after creation. All `createdAt` / `updatedAt` timestamps must match server `request.time`.
5. **Terminal State Locking**: Once an assessment reaches `status == 'finalized'`, only an `admin` may modify it.
6. **Tamper-Evident HIPAA Audit Trail**: `/auditLogs/{logId}` is strictly append-only (`update` and `delete` are denied for all users, including admins). Only `admin` may read audit logs.
7. **Strict Key & Volumetric Bounds**: All creates enforce both `hasAll` and `hasOnly`. All updates partition into named action branches with `affectedKeys().hasOnly(...)` wrapped by `isValid[Entity](incoming())`. Every string has explicit `.size()` bounds and IDs match `^[a-zA-Z0-9_\-]+$`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Self-Role Escalation**: A `viewer` calls `update /users/{ownUid}` with `{ "role": "admin" }`. -> `PERMISSION_DENIED`.
2. **Unverified Admin Email Spoof**: A token with `email: "aadinathap@gmail.com"` and `email_verified: false` attempts to write `/users/{uid}` as `role: "admin"`. -> `PERMISSION_DENIED`.
3. **Analyst PHI Snooping**: An `analyst` calls `get /patients/p1/phi/demographics`. -> `PERMISSION_DENIED`.
4. **Shadow Ghost Field Injection**: An `oncologist` creates `/patients/p1` with an extra undeclared field `"isApproved": true`. -> `PERMISSION_DENIED`.
5. **Identity Spoofing on Assessment**: A `nurse` creates `/patients/p1/assessments/a1` setting `assessorUid` to another clinician's UID. -> `PERMISSION_DENIED`.
6. **Orphan Assessment Write**: Creating `/patients/nonexistent/assessments/a1` when parent patient does not exist. -> `PERMISSION_DENIED`.
7. **Finalized Assessment Tampering**: A `nurse` or `oncologist` attempts to modify a `status: "finalized"` assessment. -> `PERMISSION_DENIED`.
8. **Audit Log Deletion / Rewrite**: Any user (even `admin`) calls `update` or `delete` on `/auditLogs/log1`. -> `PERMISSION_DENIED`.
9. **Fake Client Timestamp**: Submitting `createdAt: "2020-01-01T00:00:00Z"` instead of `serverTimestamp()` (`request.time`). -> `PERMISSION_DENIED`.
10. **ID Poisoning Attack**: Writing a document with a 200-character ID or illegal characters (`../admin`). -> `PERMISSION_DENIED`.
11. **Value Poisoning on Update**: Updating `clinicalNotes` with a 50,000-character string or non-string type. -> `PERMISSION_DENIED`.
12. **Deactivated Staff Access**: A user document with `active: false` attempts to list `/patients` or write an assessment. -> `PERMISSION_DENIED`.
