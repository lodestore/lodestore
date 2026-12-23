CREATE TABLE pg_pitr_plans (
    job_id TEXT NOT NULL PRIMARY KEY REFERENCES jobs (id) ON DELETE CASCADE,
    plan_json TEXT NOT NULL
);
