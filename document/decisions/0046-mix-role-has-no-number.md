# 0046 — Operators Install a `mix` Node; "Mix 1" and "Mix 2" Are Circuit Positions, Not Roles

**Date:** 2026-09-30
**Status:** **Draft** (proposal for maintainer review; nothing below is applied yet)
**Affects (if accepted):** documentation and operator-facing examples only —
`document/NODE_INSTALLATION_AND_MIX_CONFIGURATION.md` §1-§2.2 and §9, `deploy_nodes.sh`
comments and service names, `testing.readme.md`, `start_zero.md`.
**Does not affect:** the wire format, descriptors, consensus, path selection, the
`NodeRole` enums, or any `spec/` file. No code change is required.

## 1. Question

A node operator installing a relay sees "Guard / Mix 1 / Mix 2 / Exit" in the guide. Must
they say `mix1` or `mix2` when installing, or just `mix`?

## 2. Findings (checked against the code, 2026-09-30)

| Question | Answer | Evidence |
|---|---|---|
| Does the installer accept `mix1` / `mix2`? | **No.** Only `guard`, `mix`, `exit` | `src/ops/node_install.rs` `NodeRole::from_str`. Run: `zero node install --type mix1` → `error: unknown node type 'mix1'. Use guard, mix, or exit.` and `zero node enroll init --role mix2` → `error: unknown role 'mix2': use guard, mix or exit` |
| Does the network know a numbered role? | **No.** The role enums have one `Mix` variant | `NodeRole { Guard, Mix, Exit }` in `src/ops/node_install.rs` and in `src/discovery/dht.rs` (wire byte `Mix = 1`); `HopRole` in `src/path/privacy.rs` is `Entry, Relay, Mix, Exit` |
| Then what are "Mix1" / "Mix2" in the code? | **Positions in an L3 circuit** (hop 2 and hop 3), used as labels for error messages and comments | `src/path/path_selection.rs`: `pick_candidate_from_pool(&middle1_pool, …, "mix1")` and `"mix2"`. The label is only the `role` string of `PathSelectionError::EmptyPool` |
| Can a given mix node only be hop 2 or only hop 3? | **No.** Both positions draw from the same set of `mix` (and `relay`) nodes; which one a node gets is chosen per circuit | `middle1_pool` = relays + mixes, `middle2_pool` = mixes + relays, each filtered only for online, not revoked, distinct address and diversity |
| Does anything else number them? | Two testnet/bootstrap conveniences: client bootstrap defaults `[nodes] mix1 / mix2` (`src/config.rs`) and a port-to-name table for the Hetzner testnet (`src/ops/alpha_validation.rs`: 9002 → `mix1`, 9003 → `mix2`) | These name *addresses of the test servers*, not roles |
| What does the installer actually create for a mix node? | `zero-mix.service` (one name for every mix node), default port 9002 | `NodeRole::as_str`; `install.sh` default port table |

**Conclusion:** the role is `mix`. A network with two mix nodes simply has two nodes whose
role is `mix`. "Mix 1" and "Mix 2" describe where a mix node *may sit in one particular
circuit*, which changes from circuit to circuit.

## 3. The operator-facing inconsistency

The guide currently tells operators to run firewall and service names that the installer
never creates:

- §2.2 lists `9002/UDP (Mix 1 Node: zero-mix1)` and `9003/UDP (Mix 2 Node: zero-mix2)`.
  Installing "Mix 2" with the real installer produces `zero-mix.service`, so
  `systemctl status zero-mix2` fails.
- §1's role table has separate "Mix 1" and "Mix 2" rows with different ports, which reads as
  two kinds of node.
- §9 and `deploy_nodes.sh` use `zero-mix1` / `zero-mix2`. Those are hand-made service names
  on the existing Hetzner testnet, not something `zero node install` generates.

A new operator can therefore reasonably believe they must pick a number. They do not, and
cannot.

## 4. Proposal

1. **One role name, `mix`, everywhere an operator chooses or types a role.** Installing a
   second mix node is the same command on another server:
   `zero node install --type mix …` / `zero node enroll init --role mix …`.
2. **Reword "Mix 1 / Mix 2" as hop positions**, not roles, in the guide:
   - §1 role table: a single **Mix** row, "used as hop 2 (L2, L3) and hop 3 (L3)".
   - Keep the L3 diagram and the path text `Guard → Mix → Mix → Exit` (optionally with
     "hop 2" / "hop 3" under each box).
   - Privacy profiles: "L3: Guard → Mix → Mix → Exit (needs at least two mix nodes)".
3. **Ports are a convention, not an identity.** State once that `9001` (guard), `9002`
   (mix) and `9004` (exit) are defaults; any number of mix nodes may each use `9002` on
   their own servers. The existing testnet's second mix on `9003` is a testnet choice only.
4. **Service and unit names follow the installer:** `zero-guard`, `zero-mix`, `zero-exit`.
   The two testnet service names `zero-mix1` / `zero-mix2` stay as they are on the servers
   already deployed (renaming them is a change to live machines, out of scope here) and are
   documented as "testnet-only labels". New nodes use `zero-mix`.
5. **Minimum topology wording:** a full L3 path needs **at least two `mix` nodes** in the
   consensus (plus one guard and one exit), not "a Mix 1 and a Mix 2".

## 5. What stays as it is

- `path_selection.rs` labels `"mix1"` / `"mix2"` and the comments that say Mix1/Mix2: they
  are accurate position labels and appear only in logs and error text.
- `[nodes] mix1 = …` / `mix2 = …` in `src/config.rs`: renaming config keys would break
  existing client configs for no operator benefit. They can be documented as "first and
  second bootstrap mix address".
- `alpha_validation.rs` port-to-name table: test-server labels.
- The architecture document and ADRs 0013/0014 use "Mix 1 / Mix 2" for hop positions,
  which remains correct.

## 6. Risks and open questions

- **Testnet scripts:** `deploy_nodes.sh` still expects `zero-mix1` / `zero-mix2` unit names;
  it must keep working for the current testnet. A follow-up could let it read service
  names from the manifest (it already does) and leave the names as data.
- **Should `mix1` / `mix2` be accepted as aliases by the installer?** Not proposed. An alias
  would suggest the number changes behaviour (it does not), and two spellings of one role
  would be another thing to keep consistent in descriptors and the roster. The clear error
  message is enough.
- **Could a future design give mix nodes a fixed position** (for example a stratified mixnet)?
  That would be a protocol change needing its own ADR and spec; it is not implied here.

## 7. Follow-up work if accepted (documentation only, no code)

1. Edit the guide sections listed under "Affects".
2. Add one sentence to `zero node install --help` output: "mix nodes are not numbered; use
   `--type mix` for every mix node" (a help-text change, the only code touched, optional).
3. Update `testing.readme.md` / `start_zero.md` wording for new operators.
