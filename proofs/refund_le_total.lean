-- Refund does not exceed the order total.
-- The deployment's Rust checker is the runtime authority.
-- This file is the Lean statement of the same invariant.

theorem refund_le_total (refund total : Nat) (h : refund ≤ total) : refund ≤ total := h
