---
name: ledger
description: Finance AI monetary invariants. Apply for banking, investments, and the digital ruble when working with accounts, transfers, idempotency, status reconciliation, and smart contracts.
---

# Monetary operations

Preserve Decimal, the established rounding rules, and encryption of monetary values. Reject zero and negative amounts, insufficient balances, and transfers to oneself where these restrictions apply.

For an idempotent operation, the same key and the same parameters return the saved result without moving money again. A repeat with incompatible parameters is rejected. Check duplicates, concurrent repeats, and saving of the response and receipt where they are part of the contract.

Within a single database, the debit and the credit complete in one transaction. The balance check is performed under the required lock. If the lock order changes, check competing operations. For several databases, trace which side commits the money first, how the parts of the operation are linked by one identifier, what happens when the next step fails, and how compensation is retried without duplicates.

An external operation with an unknown outcome requires reconciliation with the same provider without resending. Preserve the sandbox restrictions and contract collateral. Preserve log encryption and the separate permissions of executors. Check the changed path against the targeted tests for retry, failure, and concurrent execution.
