"""revalidation/ — the mechanical layer under a client revalidation.

schema     the verdict file's shape, and the three verdict axes as predicates
consensus  compare pass A and pass B, and make agreement (or CONFLICT) durable data
gate       the checks, and a receipt bound to the bytes on disk

The doctrine is in .claude/skills/revalidation/SKILL.md. This package only checks form,
completeness, consistency and arithmetic: agents judge, scripts record and compare.
"""
