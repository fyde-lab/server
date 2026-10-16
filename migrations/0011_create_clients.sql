-- The client applications known to talk to this server, managed by admins
-- through `clients.v1.ClientsService`.
CREATE TABLE IF NOT EXISTS clients (
    -- A stable identifier, lowercase ASCII letters, digits and '-', e.g.
    -- "fyde-cli".
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    -- Where the client's source code lives, an http(s) URL.
    source_url TEXT NOT NULL,
    contact_email TEXT NOT NULL
);

-- The clients that exist today. The contact address is a placeholder until
-- an admin sets each client's real one (`SetClient`).
INSERT INTO clients (id, display_name, source_url, contact_email) VALUES
    ('fyde-android', 'Fyde for Android', 'https://github.com/fyde-lab/application', 'contact@fyde-lab.dev'),
    ('fyde-ios', 'Fyde for iOS', 'https://github.com/fyde-lab/application', 'contact@fyde-lab.dev'),
    ('fyde-desktop', 'Fyde for desktop', 'https://github.com/fyde-lab/application', 'contact@fyde-lab.dev'),
    ('fyde-cli', 'Fyde CLI', 'https://github.com/fyde-lab/cli', 'contact@fyde-lab.dev');
