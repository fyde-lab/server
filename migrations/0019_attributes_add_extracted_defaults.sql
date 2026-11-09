-- More default attributes, for the values clients extract from documents on
-- device (health reimbursements, tax notices, bank statements, rent receipts,
-- benefit statements, donation receipts). Every name a client extracts must
-- be a default; the meanings 0012's defaults already cover reuse them.
INSERT INTO attributes (id, user_id, name, type, description) VALUES
    (gen_random_uuid(), NULL, 'reimbursed_amount', 'amount',
        'The amount paid back to the holder (by a health insurer, for an expense claim...).'),
    (gen_random_uuid(), NULL, 'care_date', 'date',
        'The date the care a reimbursement is about was given, not the date the statement was issued on.'),
    (gen_random_uuid(), NULL, 'reference_tax_income', 'amount',
        'The reference tax income (revenu fiscal de référence) a tax notice states, which many benefits and exemptions are means-tested on.'),
    (gen_random_uuid(), NULL, 'balance', 'amount',
        'The balance of the account the document is about at the end of its period (a bank statement''s closing balance...), negative if overdrawn.'),
    (gen_random_uuid(), NULL, 'rent_amount', 'amount',
        'The rent alone, service charges excluded.'),
    (gen_random_uuid(), NULL, 'benefit_amount', 'amount',
        'The amount of a social benefit paid out (housing or family allowance, unemployment benefit...).'),
    (gen_random_uuid(), NULL, 'donation_amount', 'amount',
        'The amount donated, as a donation receipt states it.');
