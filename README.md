# Student Information System (Assignment4)

## Overview

This is a Java Swing desktop application that uses a MySQL database to manage student records.

Features:

- User authentication
- Admin and regular user roles
- Argon2 password hashing
- Automatic password hash upgrades
- Student CRUD operations
- Audit logging
- CSV export
- Role-based access control

Main source file:

```text
src/main/java/studentInfoSys.java
```

---

## Prerequisites

Before running the application, install:

- Java JDK 11 or newer
- Maven 3.8 or newer
- MySQL Server 8.0 or newer
- IntelliJ IDEA, Eclipse, or NetBeans

Verify installations:

```bash
java -version
javac -version
mvn -version
mysql --version
```

---

## Dependencies

This project uses the following Maven dependencies:

- MySQL Connector/J
- Password4j
- JSQLParser

Dependencies are downloaded automatically when Maven builds the project.

---

## Default Database Configuration

The application uses the following database settings by default:

```text
URL: jdbc:mysql://localhost:3306/students
Username: root
Password: Nathaniel.2020
```

If your MySQL credentials are different, update the values in the `Database` class before running the application.

---

## Database Setup

### 1. Create the Database

Open MySQL and run:

```sql
CREATE DATABASE students;
```

### 2. Import the Schema

From the project root:

```bash
mysql -u root -p students < db/schema.sql
```

This creates:

- `tblStudents`
- `tblAudit`

### 3. Import Seed Data

```bash
mysql -u root -p students < db/seed.sql
```

---

## Default Accounts

### Administrator

```text
Username: admin
Password: admin
Role: Admin
```

### Sample User

```text
Username: alice
Password: alice123
Role: User
```

### Sample User

```text
Username: bob
Password: bob123
Role: User
```

The application automatically upgrades plaintext passwords to Argon2 hashes after a successful login.

---

## Running the Application

### IntelliJ IDEA (Recommended)

1. Open IntelliJ IDEA.
2. Select **Open**.
3. Open the project folder.
4. Wait for Maven dependencies to download.
5. Ensure MySQL is running.
6. Ensure the database has been created and seeded.
7. Open:

```text
src/main/java/studentInfoSys.java
```

8. Locate:

```java
public static void main(String[] args)
```

9. Click the green Run button.

The application will automatically attempt to connect to the database when it starts.

---

### Build with Maven

From the project root:

```bash
mvn clean compile
```

Expected output:

```text
BUILD SUCCESS
```

---

## Usage

### Login

Use one of the seeded accounts to log in.

### Administrator Permissions

Administrators can:

- View all students
- Add students
- Update students
- Delete students
- Change any password
- Export records to CSV

### User Permissions

Regular users can:

- View their own record
- Change their own password

### Audit Logging

The application automatically records:

- ADD
- UPDATE
- DELETE
- PASSWORD_CHANGE

Audit records are stored in:

```text
tblAudit
```

---

## Troubleshooting

### Database Connection Failed

Verify:

- MySQL is running
- Port 3306 is available
- The `students` database exists
- Database credentials are correct

### Unknown Database 'students'

Run:

```sql
CREATE DATABASE students;
```

Then import the schema and seed files again.

### Access Denied for User

Verify the username and password configured in the `Database` class.

### Maven Build Failure

Verify:

```bash
java -version
mvn -version
```

Both commands should return valid installations.

### Login Fails

Verify the seed data was imported:

```sql
SELECT UserName, role_id FROM tblStudents;
```

Expected users:

```text
admin
alice
bob
```

---

## Project Structure

```text
Assignment4/
│
├── db/
│   ├── schema.sql
│   └── seed.sql
│
├── src/
│   └── main/
│       └── java/
│           └── studentInfoSys.java
│
├── pom.xml
└── README.md
```

---

## Future Improvements

- Executable JAR packaging
- External configuration files
- Environment variable support
- Improved validation
- Automated testing
- Search and filtering
- Pagination support
- Password reset functionality
- Docker deployment