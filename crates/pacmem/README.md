# binius_pacmem

`binius_pacmem` is the workspace crate for implementing the Pacmem memory-checking protocol on
top of the existing Binius crates.

The crate is intentionally thin at this stage: it names the Pacmem relations and protocol steps,
while reusing Binius implementations for multilinear extensions, sumcheck transcripts, and GKR as
iterated sumcheck.

## Modules

### `fields`

Defines the field aliases used by Pacmem:

- `SmallField = BinaryField1b`
- `MediumField = BinaryField32b`
- `LargeField = BinaryField128b`

It also exposes default packed field aliases for the current target architecture.

### `mle`

Small helpers around `binius_math::MultilinearExtension` and
`binius_math::MultilinearQuery`.

This module does not reimplement MLE logic. It provides Pacmem-facing constructors and evaluation
helpers that delegate to `binius_math`.

### `sumcheck`

Pacmem-facing wrappers and re-exports for `binius_core::protocols::sumcheck`.

It provides helper constructors for claims and thin `prove`, `prove_batch`, `verify`, and
`verify_batch` functions. The actual sumcheck protocol remains Binius' implementation.

### `gkr`

Models the paper's GKR protocol as iterated sumcheck.

Each GKR layer is represented as a batch of Binius sumcheck provers or verifier claims. The caller
constructs each layer's sumcheck polynomial, typically of the form:

```text
eq(x_i, b) * C_i(f_{i + 1}, b)
```

The module runs those layer reductions in order and returns the reduced evaluation claims.

### `product_check`

Defines the product-check relation from the paper:

```text
a_0 * prod_{x in H^{ell_0}} g_0(x) = a_1 * prod_{x in H^{ell_1}} g_1(x)
```

The module records the relation, padding helpers, and proof/verification entry points. Proof
execution is delegated to `gkr`, so the concrete multiplication-tree GKR layer provers are supplied
by the caller.

### `read_write_mset`

Defines the Section 4.1 read/write multiset equality protocols.

It includes:

- tuple packing into `LargeField`
- read/write factor helpers
- arbitrary-address and subspace-address relation structs
- product-check construction for both Section 4.1 variants
- prove/verify entry points delegating to `product_check`

The module currently implements the algebraic relation and protocol orchestration. The next layer
is to construct concrete Binius sumcheck provers for the product circuit used by the product check.

## Build

The crate is included by the workspace glob in the root `Cargo.toml`.

```bash
cargo build --release -p binius_pacmem
```

For checking this crate during development:

```bash
cargo check -p binius_pacmem --locked
```

