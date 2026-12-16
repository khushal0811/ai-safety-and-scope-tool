-- 016: tighten two tables that the backend alone should be writing.
--
-- 1. user_api_vault holds encrypted provider keys. The backend (service role) is the only
--    reader and writer, so clients get no access at all. Before this, a signed-in user
--    could read their own ciphertext or overwrite it directly with the anon key.
--
-- 2. audit_logs is a tamper-evident ledger. Clients already cannot write to it (012), but
--    the service role could still rewrite history. This trigger keeps the rows immutable:
--      * UPDATE may change only deleted_at (soft delete) and the two chain-hash columns
--        (the documented re-anchor procedure, see docs/ATTESTATION_REANCHOR.md);
--      * DELETE is allowed only as the cascade from deleting the owning auth user.
--
-- Safe to run more than once.

-- 1. Vault: backend only ------------------------------------------------------------
DROP POLICY IF EXISTS "Users can only select their own API vault" ON public.user_api_vault;
DROP POLICY IF EXISTS "Users can insert or update their own API vault" ON public.user_api_vault;
DROP POLICY IF EXISTS "Users can delete their own API vault" ON public.user_api_vault;
REVOKE ALL ON public.user_api_vault FROM anon, authenticated;
ALTER TABLE public.user_api_vault ENABLE ROW LEVEL SECURITY;

-- 2. Ledger: immutable except soft delete and re-anchoring ---------------------------
CREATE OR REPLACE FUNCTION public.audit_logs_immutable()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        -- A cascade from auth.users runs inside the foreign-key trigger, so depth > 1.
        IF pg_trigger_depth() > 1 THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'audit_logs is append-only: rows cannot be deleted (use deleted_at)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF (to_jsonb(NEW) - 'deleted_at' - 'prev_hash' - 'chain_hash')
       IS DISTINCT FROM
       (to_jsonb(OLD) - 'deleted_at' - 'prev_hash' - 'chain_hash') THEN
        RAISE EXCEPTION 'audit_logs is append-only: only deleted_at and chain hashes may change'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- A soft delete marker, once set, is final.
    IF OLD.deleted_at IS NOT NULL AND NEW.deleted_at IS DISTINCT FROM OLD.deleted_at THEN
        RAISE EXCEPTION 'audit_logs is append-only: deleted_at cannot be changed once set'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.audit_logs_immutable() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS audit_logs_immutable_trg ON public.audit_logs;
CREATE TRIGGER audit_logs_immutable_trg
    BEFORE UPDATE OR DELETE ON public.audit_logs
    FOR EACH ROW EXECUTE FUNCTION public.audit_logs_immutable();
