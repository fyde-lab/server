-- Definitions of the attributes documents can carry in their (client-side
-- encrypted) metadata: a name, the type its values must have, and what it
-- means. Values themselves never reach this table.
CREATE TABLE IF NOT EXISTS attributes (
    id UUID PRIMARY KEY,
    -- The user who defined this attribute, or NULL for a default attribute,
    -- shared by every user.
    user_id UUID NULL REFERENCES users (id),
    -- snake_case, as validated by the attributes service.
    name TEXT NOT NULL,
    type TEXT NOT NULL CHECK (
        type IN ('string', 'integer', 'float', 'boolean', 'date', 'amount', 'select')
    ),
    description TEXT NOT NULL DEFAULT ''
);

-- At most one default per name, and one definition per name for a user.
CREATE UNIQUE INDEX IF NOT EXISTS idx_attributes_default_name
    ON attributes (name) WHERE user_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_attributes_user_id_name
    ON attributes (user_id, name) WHERE user_id IS NOT NULL;

INSERT INTO attributes (id, user_id, name, type, description) VALUES
    (gen_random_uuid(), NULL, 'issued_on', 'date',
        'The date the document was issued on, as printed on it.'),
    (gen_random_uuid(), NULL, 'issuer', 'string',
        'The name of the organization or person who issued the document.'),
    (gen_random_uuid(), NULL, 'reference', 'string',
        'The issuer''s own identifier for the document (invoice, contract or notice number...).'),
    (gen_random_uuid(), NULL, 'period_start', 'date',
        'The first day of the period the document covers (a payslip''s month, a statement''s...).'),
    (gen_random_uuid(), NULL, 'period_end', 'date',
        'The last day of the period the document covers.'),
    (gen_random_uuid(), NULL, 'total_amount', 'amount',
        'The total amount charged, taxes included.'),
    (gen_random_uuid(), NULL, 'due_on', 'date',
        'The date payment is due by.'),
    (gen_random_uuid(), NULL, 'gross_pay', 'amount',
        'The pay before deductions.'),
    (gen_random_uuid(), NULL, 'net_pay', 'amount',
        'The pay actually paid out, after deductions.'),
    (gen_random_uuid(), NULL, 'tax_year', 'integer',
        'The year of income the document is about (not the year it was issued in).'),
    (gen_random_uuid(), NULL, 'tax_amount', 'amount',
        'The amount of tax due, or refunded if negative.');
