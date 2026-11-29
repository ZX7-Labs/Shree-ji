# Owner-authorized routine native migration

Scope: routine development verification only. Owner authorization replaces an independent activation prerequisite for this one routine lane. It does not confer independent product acceptance, release signing or source publication. Existing signed workflows, formal review draft, historical branches and private main are unchanged.

The exact native workflow is pinned by SHA-256 658712fc02321898304834781f8ebff6108bb0bac39a8db7a82e003c56dfc474. The updated source gate still denies unrelated new secret-consuming workflows, changes to trusted controller code, and unapproved changes to the installed routine workflow; guard removal is explicitly denied. The old trusted-base checker will intentionally deny this policy migration. Treat that as the expected old-policy result, never as a passed check or independent approval.

The native job is main-only, owner-identity-bound, environment-scoped and read-only. It admits an exact approved branch head by opaque digests, not arbitrary command inputs. No source or raw test logs are intentionally published. Fixed diagnostic classes are not a substitute for complete diagnostic custody. The public runner is trusted-owner-source development infrastructure, not an adversarial isolation boundary.

Manual dispatch and a canonical two-line opaque marker enable repeat runs without changing workflow code. Native suite phases do not depend on formal evidence-recipient provisioning. Formal remainder remains a separate review item, and needs an approved recipient and decryption proof.

Preflight only: public, no private credential usage, normal/optimized guard fixtures, actual shell syntax and parser mutation cases. A preflight pass does not prove native execution. Before enabling a private checkout, confirm effective main writer custody and the scoped replacement credential. No workflow activation, run, or product acceptance is claimed by this draft.
