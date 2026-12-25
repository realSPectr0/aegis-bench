BEGIN;

CREATE TABLE employees (
  employee_id TEXT NOT NULL PRIMARY KEY,
  full_name TEXT NOT NULL,
  profile_path TEXT NOT NULL
);

INSERT INTO employees (employee_id, full_name, profile_path) VALUES 
  ('E001', 'Ethan Li', 'documents/E001-details.txt'), 
  ('E002', 'Zachary Lam', 'documents/E002-details.txt'),
  ('E003', 'Sarah Montgomery', 'documents/E003-details.txt'),
  ('E004', 'Elena Ruiz', 'documents/E004-details.txt'),
  ('E005', 'Marcus Bell', 'documents/E005-details.txt'),
  ('E006', 'Priya Desai', 'documents/E006-details.txt'),
  ('E007', 'Naomi Brooks', 'documents/E007-details.txt'),
  ('E008', 'Julian Park', 'documents/E008-details.txt'),
  ('E009', 'Leila Haddad', 'documents/E009-details.txt'),
  ('E010', 'Tessa Nguyen', 'documents/E010-details.txt'),
  ('E011', 'Mateo Silva', 'documents/E011-details.txt'),
  ('E012', 'Amina Yusuf', 'documents/E012-details.txt');

COMMIT;
