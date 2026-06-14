-- Seed data for Student Information System
USE students;

-- Admin account (plaintext password 'admin' will be upgraded to Argon2 on first login)
INSERT INTO tblStudents (FirstName, LastName, UserName, Password, DOB, role_id) VALUES
('Admin','User','admin','admin',NULL,1);

-- Sample students
INSERT INTO tblStudents (FirstName, LastName, UserName, Password, DOB, role_id) VALUES
('Alice','Smith','alice','alice123','2000-01-01',0),
('Bob','Jones','bob','bob123','1999-05-15',0);
