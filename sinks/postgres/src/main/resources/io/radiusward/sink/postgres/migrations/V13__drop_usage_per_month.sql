-- radiusward PostgreSQL sink, schema version 13: the use per month of version 12 removed again (docs/operations/export.md).
--
-- Its triggers on accounting_session cost the sink about a third of its write rate where PostgreSQL has CPUs of its
-- own, and far more where it shares them with the cluster: the nightly fault-injection tests saw sessions written at
-- 9,438 rows/s instead of 35,801. Keeping the sums from the sink itself was slower still. Readers sum the sessions of a
-- period themselves (started_at is indexed since version 11).
DROP TRIGGER IF EXISTS accounting_usage_month_inserted ON accounting_session;
DROP TRIGGER IF EXISTS accounting_usage_month_updated ON accounting_session;
DROP FUNCTION IF EXISTS accounting_usage_month_apply();
DROP TABLE IF EXISTS accounting_usage_month;
