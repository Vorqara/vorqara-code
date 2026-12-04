DO $$
DECLARE
    plan_count INTEGER;
    subscription_count INTEGER;
BEGIN
    SELECT count(*) INTO plan_count FROM app.subscription_plans;
    SELECT count(*) INTO subscription_count FROM app.subscriptions;
    IF plan_count <> 0 THEN
      RAISE EXCEPTION 'Commercial plans and quotas must remain unset until launch economics are validated';
    END IF;
    IF subscription_count <> 0 THEN
      RAISE EXCEPTION 'Migration unexpectedly created customer subscriptions';
    END IF;
    IF NOT (SELECT relforcerowsecurity FROM pg_class WHERE oid = 'app.findings'::regclass) THEN
      RAISE EXCEPTION 'FORCE ROW LEVEL SECURITY is not enabled on findings';
    END IF;
    IF NOT (SELECT relforcerowsecurity FROM pg_class WHERE oid = 'app.subscriptions'::regclass) THEN
      RAISE EXCEPTION 'FORCE ROW LEVEL SECURITY is not enabled on subscriptions';
    END IF;
END
$$;
