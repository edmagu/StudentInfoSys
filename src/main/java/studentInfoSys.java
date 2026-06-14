
// Swing UI toolkit import: core components
import javax.swing.*;
// Swing borders utilities (LineBorder, MatteBorder, etc.)
import javax.swing.border.*;
// Table model & header classes
import javax.swing.table.*;
// Text component type used for styling fields
import javax.swing.text.JTextComponent;
// AWT for graphics, layout, and color classes
import java.awt.*;
// IO for file export (CSV)
import java.io.*;
// JDBC SQL classes for database interactions
import java.sql.*;
// Utility collections and helpers
import java.util.*;
// Explicit List type import (clarity)
import java.util.List;
// Concurrency-friendly maps for SQL tokenizer cache
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
// SQL parser used to validate/tokenize user SQL
import net.sf.jsqlparser.parser.CCJSqlParserUtil;
import net.sf.jsqlparser.statement.Statement;
// Password hashing library
import com.password4j.*;

// MySQL DataSource convenience class for obtaining connections
import com.mysql.cj.jdbc.MysqlDataSource;

// Entrypoint class that kicks off the Swing GUI.
public class studentInfoSys {
    public static void main(String[] args) {
        try {
            // Request Nimbus L&F for modern UI appearance
            UIManager.setLookAndFeel("javax.swing.plaf.nimbus.NimbusLookAndFeel");
        } catch (Exception e) {
            // If L&F fails, print the error but continue
            System.err.println(e);
        }
        // Create GUI on the Event Dispatch Thread to be thread-safe
        SwingUtilities.invokeLater(GUI::new);
    }
}

// ─── Database Access Layer
// ─────────────────────────────────────────────────────────────────

// Thin database access layer that manages connection, authentication, and CRUD.
class Database {
    private static final String DEFAULT_URL = "jdbc:mysql://localhost:3306/students";
    private static final String DEFAULT_USER = "root";
    private static final String DEFAULT_PASS = "Nathaniel.2020";
    private static final String TABLE = "tblStudents";
    private static final String ARGON2_PREFIX = "$argon2";

    // Default DB connection configuration constants above.
    // Instance state with sensible defaults pulled from constants.
    private String dbUrl = DEFAULT_URL;
    private String username = DEFAULT_USER;
    private String password = DEFAULT_PASS;
    // current application user and role tracked after authentication
    private String currentAppUser = "";
    private int currentAppRole = -1;
    // JDBC connection handle
    private Connection connection;
    // Whether we have a live DB connection
    private boolean loggedIn;
    // Cache/tokenizer used to validate SQL strings before execution
    private final SqlTokenizerCache sqlTokenizerCache = new SqlTokenizerCache();

    public String getDbUrl() {
        /*
         * getDbUrl
         * Returns the JDBC URL used to connect to the database.
         * - No side effects.
         * - The value originates from the constructor defaults or from `setDbUrl`.
         * - Useful for diagnostics and displaying current connection target.
         */
        return dbUrl;
    }

    public void setDbUrl(String v) {
        /*
         * setDbUrl
         * Replace the JDBC URL used for new connections.
         * - Only affects subsequent calls to `login()` or implicit
         * `ensureConnection()`.
         * - Does not close or re-open an existing connection; call `disconnect()` first
         * if
         * you need the new URL to take effect immediately.
         */
        this.dbUrl = v;
    }

    public String getUsername() {
        /*
         * getUsername
         * Returns the username credential used for obtaining a JDBC connection.
         * - Does not reveal the application user (see `getCurrentAppUser`).
         */
        return username;
    }

    public void setUsername(String v) {
        /*
         * setUsername
         * Set the DB account username. Like `setDbUrl`, changing this does not
         * immediately affect a live connection.
         */
        this.username = v;
    }

    public String getPassword() {
        /*
         * getPassword
         * Returns the database account password stored in-memory.
         * - This method reflects runtime state; callers should avoid logging this
         * value.
         */
        return password;
    }

    public void setPassword(String v) {
        /*
         * setPassword
         * Set the DB account password used when creating a new JDBC connection.
         * - For security, prefer setting credentials via environment or a secrets
         * manager.
         */
        this.password = v;
    }

    public String getTableName() {
        /*
         * getTableName
         * Returns the logical table name that this data layer operates on.
         * This is a constant in this application but exposed so other code can read it.
         */
        return TABLE;
    }

    public Connection getConnection() {
        /*
         * getConnection
         * Returns the active JDBC `Connection` or null if not connected.
         * - The caller MUST NOT close this connection directly; use `disconnect()`.
         */
        return connection;
    }

    public boolean isLoggedIn() {
        /*
         * isLoggedIn
         * Returns true when `login()` has successfully opened a JDBC connection.
         */
        return loggedIn;
    }

    public String getCurrentAppUser() {
        /*
         * getCurrentAppUser
         * Returns the application username that last authenticated via
         * `authenticateUser`. This differs from the DB credentials returned by
         * `getUsername`/`getPassword` which are used to connect to MySQL.
         */
        return currentAppUser;
    }

    public int getCurrentAppRole() {
        /*
         * getCurrentAppRole
         * Returns the role id (e.g., 0=user, 1=admin) for the currently authenticated
         * application user. -1 indicates no authenticated app user.
         */
        return currentAppRole;
    }

    public void login() throws SQLException {
        /*
         * login
         * Open a new JDBC connection using the configured `dbUrl`, `username`, and
         * `password` fields.
         * Preconditions: none (method will close any existing connection first).
         * Side effects:
         * - Closes any existing connection (via `disconnect`).
         * - Sets `connection` and marks `loggedIn = true` on success.
         * - Ensures the `Password` column has enough length to store modern hashes.
         * Throws: SQLException if the DataSource cannot connect or if schema alteration
         * fails.
         */
        // Ensure any previous connection is closed first
        disconnect();
        // Configure MySQL DataSource and open a connection
        MysqlDataSource ds = new MysqlDataSource();
        ds.setURL(dbUrl);
        ds.setUser(username);
        ds.setPassword(password);
        connection = ds.getConnection();
        // Ensure schema can store hashed passwords (VARCHAR length)
        ensurePasswordColumnCanStoreHashes();
        // Mark connection state
        loggedIn = true;
    }

    public void disconnect() {
        /*
         * disconnect
         * Cleanly close the active JDBC connection if present and reset all
         * connection-related state (loggedIn, currentAppUser, currentAppRole).
         * - This method swallows SQLExceptions from `close()` because callers
         * usually just want a best-effort close.
         */
        if (connection != null) {
            try {
                connection.close();
            } catch (SQLException ignored) {
            }
            connection = null;
        }
        loggedIn = false;
        currentAppUser = "";
        currentAppRole = -1;
    }

    public void logout() {
        /*
         * logout
         * Clear application authentication state but do not close the DB connection.
         * - Use `disconnect()` to also close the underlying JDBC connection.
         */
        currentAppUser = "";
        currentAppRole = -1;
    }

    public int authenticateUser(String appUser, String appPass) throws SQLException {
        ensureConnection();
        String sql = "SELECT role_id, Password FROM `" + TABLE + "` WHERE UserName=?";
        /*
         * authenticateUser
         * Validate application credentials (appUser/appPass) against the
         * `tblStudents` table row with matching username.
         * Behavior:
         * - Ensures there is an active DB connection.
         * - Loads stored password and role_id for the supplied username.
         * - If the stored password is an Argon2 hash, verifies via `password4j`.
         * - If the stored password is plain text and matches, upgrades it to Argon2
         * by calling `upgradeStoredPassword`.
         * - On success: sets `currentAppUser` and `currentAppRole` and returns role id.
         * - On failure: returns -1.
         * Security notes:
         * - Uses a prepared statement to avoid SQL injection.
         */
        // Prepare statement using tokenizer for validation
        try (PreparedStatement ps = prepareSecureStatement(sql)) {
            ps.setString(1, appUser);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    // Retrieve stored password (may be plain or hashed)
                    String storedPassword = rs.getString("Password");
                    // Check password match using hashing helper
                    if (isPasswordMatch(appPass, storedPassword)) {
                        // If stored password uses plaintext, upgrade it to Argon2
                        if (!isArgon2Hash(storedPassword)) {
                            upgradeStoredPassword(appUser, storedPassword, hashPassword(appPass));
                        }
                        // Set authenticated user state and return role id
                        currentAppUser = appUser;
                        currentAppRole = rs.getInt("role_id");
                        return currentAppRole;
                    }
                }
            }
        }
        // Authentication failed
        return -1;
    }

    public QueryResult loadVisibleStudents() throws SQLException {
        /*
         * loadVisibleStudents
         * Return a `QueryResult` representing the rows the current app user is
         * allowed to see.
         * - Admins (role_id == 1) receive all rows: `SELECT * FROM tblStudents`.
         * - Non-admins only receive their own row (filter by UserName).
         * Preconditions: caller must be authenticated (checked via
         * ensureAuthenticated).
         */
        ensureConnection();
        ensureAuthenticated();
        if (currentAppRole == 1)
            return query("SELECT * FROM `" + TABLE + "`");
        String sql = "SELECT * FROM `" + TABLE + "` WHERE UserName=?";
        // Non-admin users only see their own row
        try (PreparedStatement ps = prepareSecureStatement(sql)) {
            ps.setString(1, currentAppUser);
            try (ResultSet rs = ps.executeQuery()) {
                return readResult(rs);
            }
        }
    }

    // Literally adds student
    public int addStudent(String stuId, String firstName, String lastName,
            String userName, String userPass, String dob, int roleId) throws SQLException {
        ensureConnection();
        ensureAuthenticated();
        // Prevent duplicate usernames at the DB/API level
        String existing = findStudentIdForUsername(userName);
        if (existing != null && !existing.isBlank()) {
            throw new SQLException("Username already exists: " + userName);
        }
        boolean withId = stuId != null && !stuId.isBlank();
        String sql = withId
                ? "INSERT INTO `" + TABLE
                        + "` (StuID,FirstName,LastName,UserName,Password,DOB,role_id) VALUES (?,?,?,?,?,?,?)"
                : "INSERT INTO `" + TABLE + "` (FirstName,LastName,UserName,Password,DOB,role_id) VALUES (?,?,?,?,?,?)";
        /*
         * addStudent
         * Insert a new student record into the `tblStudents` table.
         * - If `stuId` is provided (non-blank) it is used as the explicit primary key;
         * otherwise an auto-increment value from the database is expected.
         * - The provided `userPass` is hashed using Argon2 before storage.
         * - Returns the JDBC update count (1 on success).
         */
        // Insert a new student row; optionally accept explicit StuID
        try (PreparedStatement ps = prepareSecureStatement(sql)) {
            String hashedPassword = hashPassword(userPass);
            int i = 1;
            if (withId)
                ps.setInt(i++, Integer.parseInt(stuId.trim()));
            ps.setString(i++, firstName);
            ps.setString(i++, lastName);
            ps.setString(i++, userName);
            ps.setString(i++, hashedPassword);
            ps.setString(i++, dob);
            ps.setInt(i, roleId);
            // Execute insert and return affected rows (should be 1)
            int res = ps.executeUpdate();
            if (res > 0) {
                // Record audit event (target StuID may be provided by caller)
                insertAudit("ADD", currentAppUser, withId ? stuId == null ? null : stuId.trim() : null,
                        "Added user: " + userName);
            }
            return res;
        }
    }

    public int updateStudentProfile(String stuId, String firstName, String lastName, String dob) throws SQLException {
        ensureConnection();
        ensureAuthenticated();
        String sql = "UPDATE `" + TABLE
                + "` SET FirstName=COALESCE(?,FirstName),LastName=COALESCE(?,LastName),DOB=COALESCE(?,DOB) WHERE StuID=?";
        /*
         * updateStudentProfile
         * Partially update a student's visible profile fields (FirstName, LastName,
         * DOB)
         * while allowing callers to pass blank values to leave a field unchanged.
         * Implementation uses SQL `COALESCE(?, Column)` so passing null keeps the
         * previous value. Returns the number of rows updated (0 or 1).
         */
        // Partial update using COALESCE to leave fields unchanged when blank
        try (PreparedStatement ps = prepareSecureStatement(sql)) {
            ps.setString(1, blankToNull(firstName));
            ps.setString(2, blankToNull(lastName));
            ps.setString(3, blankToNull(dob));
            ps.setInt(4, Integer.parseInt(stuId.trim()));
            return ps.executeUpdate();
        }
    }

    public int updateStudent(String stuId, String firstName, String lastName,
            String userName, String userPass, String dob, int roleId) throws SQLException {
        ensureConnection();
        ensureAuthenticated();
        // If changing username, ensure the new username isn't already taken by another
        // student
        if (userName != null && !userName.isBlank()) {
            String found = findStudentIdForUsername(userName);
            if (found != null && !found.isBlank() && !found.equals(stuId == null ? "" : stuId.trim())) {
                throw new SQLException("Username already exists: " + userName);
            }
        }
        String sql = "UPDATE `" + TABLE
                + "` SET FirstName=COALESCE(?,FirstName),LastName=COALESCE(?,LastName),UserName=COALESCE(?,UserName),Password=COALESCE(?,Password),DOB=COALESCE(?,DOB),role_id=COALESCE(?,role_id) WHERE StuID=?";
        /*
         * updateStudent
         * Admin-oriented update that can change all user fields including role and
         * password. If `userPass` is blank, the password field is left unchanged.
         * The method uses COALESCE(...) and sets `role_id` to NULL when `roleId` < 0
         * (caller-controlled sentinel).
         */
        // Full update allowing selective fields to be left unchanged
        try (PreparedStatement ps = prepareSecureStatement(sql)) {
            String passwordToStore = (userPass == null || userPass.isBlank()) ? null : hashPassword(userPass);
            ps.setString(1, blankToNull(firstName));
            ps.setString(2, blankToNull(lastName));
            ps.setString(3, blankToNull(userName));
            ps.setString(4, passwordToStore);
            ps.setString(5, blankToNull(dob));
            ps.setObject(6, roleId < 0 ? null : roleId, java.sql.Types.INTEGER);
            ps.setInt(7, Integer.parseInt(stuId.trim()));
            int res = ps.executeUpdate();
            if (res > 0) {
                insertAudit("UPDATE", currentAppUser, stuId == null ? null : stuId.trim(),
                        "Updated user: " + (userName == null ? "(unchanged)" : userName));
            }
            return res;
        }
    }

    public int changePassword(String stuId, String newPassword) throws SQLException {
        ensureConnection();
        ensureAuthenticated();
        if (newPassword == null || newPassword.isBlank()) {
            return 0;
        }
        /*
         * changePassword
         * Change the password for a student record.
         * Behavior:
         * - If `stuId` is provided, attempt to change that student's password.
         * - If `stuId` is blank and caller is non-admin, resolves the caller's own
         * StuID.
         * - Non-admin callers can only change their own password; admins may change
         * any.
         * - The new password is hashed before storage; blank `newPassword` is a no-op.
         */
        // Determine which student ID we're changing (admins can pass a target)
        String targetStuId = resolvePasswordTargetStuId(stuId);
        // Non-admins may only change their own password
        if (currentAppRole != 1) {
            String owner = findUsernameForStudent(targetStuId);
            if (!currentAppUser.equals(owner)) {
                throw new SQLException("You can only change your own password.");
            }
        }

        // Update stored password with a securely hashed value
        String sql = "UPDATE `" + TABLE + "` SET Password=? WHERE StuID=?";
        try (PreparedStatement ps = prepareSecureStatement(sql)) {
            ps.setString(1, hashPassword(newPassword));
            ps.setInt(2, Integer.parseInt(targetStuId.trim()));
            int res = ps.executeUpdate();
            if (res > 0) {
                insertAudit("PASSWORD_CHANGE", currentAppUser, targetStuId, "Password changed");
            }
            return res;
        }
    }

    public int deleteStudent(String stuId) throws SQLException {
        ensureConnection();
        ensureAuthenticated();
        String sql = "DELETE FROM `" + TABLE + "` WHERE StuID=?";
        try (PreparedStatement ps = prepareSecureStatement(sql)) {
            ps.setInt(1, Integer.parseInt(stuId.trim()));
            int res = ps.executeUpdate();
            if (res > 0) {
                insertAudit("DELETE", currentAppUser, stuId == null ? null : stuId.trim(), "Deleted student");
            }
            return res;
        }
    }

    public ExecutionResult execute(String sql) throws SQLException {
        ensureConnection();
        ensureAuthenticated();
        // Execute arbitrary SQL after tokenization/validation
        try (PreparedStatement ps = prepareSecureStatement(sql)) {
            boolean hasRs = ps.execute();
            if (hasRs) {
                try (ResultSet rs = ps.getResultSet()) {
                    return ExecutionResult.forQuery(readResult(rs));
                }
            }
            return ExecutionResult.forUpdate(ps.getUpdateCount());
        }
    }

    private QueryResult query(String sql) throws SQLException {
        // Helper that runs a SELECT and materializes results into QueryResult
        try (PreparedStatement ps = prepareSecureStatement(sql);
                ResultSet rs = ps.executeQuery()) {
            return readResult(rs);
        }
    }

    private PreparedStatement prepareSecureStatement(String sql) throws SQLException {
        /*
         * prepareSecureStatement
         * Run SQL tokenization/validation before creating a `PreparedStatement`.
         * Purpose:
         * - Validate the SQL text early to catch syntax errors or obviously
         * malformed statements.
         * - Keep a central tokenization point so audit or additional checks
         * (whitelisting, statement-type restrictions) can be added later.
         * After validation this returns a normal `PreparedStatement` for
         * parameter binding. This method does not modify the SQL text.
         */
        // Tokenize/validate SQL to catch malformed or dangerous input
        sqlTokenizerCache.tokenize(sql);
        // Return a normal prepared statement for parameter binding
        return connection.prepareStatement(sql);
    }

    private void ensurePasswordColumnCanStoreHashes() throws SQLException {
        // Ensure Password column is long enough for modern hashes
        String sql = "ALTER TABLE `" + TABLE + "` MODIFY COLUMN Password VARCHAR(255) NOT NULL";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.executeUpdate();
        }
    }

    private String hashPassword(String plainPassword) {
        // Hash using password4j Argon2; treat null as empty
        return Password.hash(plainPassword == null ? "" : plainPassword).withArgon2().getResult();
    }

    private boolean isArgon2Hash(String storedPassword) {
        // Argon2 hashes start with the ARGON2_PREFIX marker
        return storedPassword != null && storedPassword.startsWith(ARGON2_PREFIX);
    }

    private boolean isPasswordMatch(String plainPassword, String storedPassword) {
        if (storedPassword == null) {
            return false;
        }
        // If hash is Argon2, verify via library; otherwise compare plaintext (legacy)
        if (isArgon2Hash(storedPassword)) {
            return Password.check(plainPassword == null ? "" : plainPassword, storedPassword).withArgon2();
        }
        return Objects.equals(plainPassword, storedPassword);
    }

    private void upgradeStoredPassword(String userName, String oldPassword, String newPasswordHash)
            throws SQLException {
        String sql = "UPDATE `" + TABLE + "` SET Password=? WHERE UserName=? AND Password=?";
        // Replace old password with new hash only if the old value still matches
        try (PreparedStatement ps = prepareSecureStatement(sql)) {
            ps.setString(1, newPasswordHash);
            ps.setString(2, userName);
            ps.setString(3, oldPassword);
            ps.executeUpdate();
        }
    }

    private void insertAudit(String action, String performedBy, String targetStuId, String details)
            throws SQLException {
        // Record an audit row into `tblAudit`. If targetStuId is null/blank,
        // store NULL for the foreign key.
        String sql = "INSERT INTO tblAudit (action, performed_by, target_stu_id, details, created_at) VALUES (?,?,?,?,?)";
        try (PreparedStatement ps = prepareSecureStatement(sql)) {
            ps.setString(1, action);
            ps.setString(2, performedBy == null ? "" : performedBy);
            if (targetStuId == null || targetStuId.isBlank())
                ps.setNull(3, java.sql.Types.INTEGER);
            else
                ps.setInt(3, Integer.parseInt(targetStuId.trim()));
            ps.setString(4, details == null ? "" : details);
            ps.setTimestamp(5, new java.sql.Timestamp(System.currentTimeMillis()));
            ps.executeUpdate();
        }
    }

    // Helper methods for authentication and user-student resolution
    private String fetchStoredPassword(String stuId) throws SQLException {
        String sql = "SELECT Password FROM `" + TABLE + "` WHERE StuID=?";
        try (PreparedStatement ps = prepareSecureStatement(sql)) {
            ps.setInt(1, Integer.parseInt(stuId.trim()));
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return rs.getString("Password");
                }
            }
        }
        // Return a hash of empty string if not found (avoid nulls)
        return hashPassword("");
    }

    private String blankToNull(String value) {
        // Normalize blank/empty strings to null for SQL COALESCE usage
        return value == null || value.isBlank() ? null : value.trim();
    }

    private String resolvePasswordTargetStuId(String stuId) throws SQLException {
        if (stuId != null && !stuId.isBlank()) {
            return stuId.trim();
        }
        if (currentAppRole == 1) {
            throw new SQLException("Select a student before changing a password.");
        }
        // For non-admins, resolve their own student id via username
        String ownStuId = findStudentIdForUsername(currentAppUser);
        if (ownStuId == null || ownStuId.isBlank()) {
            throw new SQLException("Your student record could not be found.");
        }
        return ownStuId;
    }

    public String findStudentIdForUsername(String userName) throws SQLException {
        String sql = "SELECT StuID FROM `" + TABLE + "` WHERE UserName=?";
        try (PreparedStatement ps = prepareSecureStatement(sql)) {
            ps.setString(1, userName);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return String.valueOf(rs.getInt("StuID"));
                }
            }
        }
        return null;
    }

    private String findUsernameForStudent(String stuId) throws SQLException {
        String sql = "SELECT UserName FROM `" + TABLE + "` WHERE StuID=?";
        try (PreparedStatement ps = prepareSecureStatement(sql)) {
            ps.setInt(1, Integer.parseInt(stuId.trim()));
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return rs.getString("UserName");
                }
            }
        }
        return "";
    }

    private void ensureConnection() throws SQLException {
        // Lazily open connection if not present
        if (!loggedIn || connection == null)
            login();
    }

    private void ensureAuthenticated() throws SQLException {
        // Ensure an application user has authenticated
        if (currentAppRole == -1 || currentAppUser.isBlank())
            throw new SQLException("Please log in with an app username and password.");
    }

    private QueryResult readResult(ResultSet rs) throws SQLException {
        ResultSetMetaData meta = rs.getMetaData();
        int cols = meta.getColumnCount();
        List<String> columns = new ArrayList<>();
        // Collect column names
        for (int i = 1; i <= cols; i++)
            columns.add(meta.getColumnName(i));
        // Collect each row as Object[]
        List<Object[]> rows = new ArrayList<>();
        while (rs.next()) {
            Object[] row = new Object[cols];
            for (int i = 1; i <= cols; i++)
                row[i - 1] = rs.getObject(i);
            rows.add(row);
        }
        return new QueryResult(columns, rows);
    }

    public static class QueryResult {
        private List<String> columnNames;
        private List<Object[]> rows;

        // Simple DTO for query results: column names + rows
        public QueryResult(List<String> c, List<Object[]> r) {
            columnNames = c;
            rows = r;
        }

        public List<String> getColumnNames() {
            return columnNames;
        }

        public void setColumnNames(List<String> v) {
            this.columnNames = v;
        }

        public List<Object[]> getRows() {
            return rows;
        }

        public void setRows(List<Object[]> v) {
            this.rows = v;
        }
    }

    public static class ExecutionResult {
        private final boolean hasResultSet;
        private final QueryResult queryResult;
        private final int updateCount;

        // ExecutionResult wraps either a QueryResult or an update count
        private ExecutionResult(boolean h, QueryResult qr, int u) {
            hasResultSet = h;
            queryResult = qr;
            updateCount = u;
        }

        public static ExecutionResult forQuery(QueryResult qr) {
            return new ExecutionResult(true, qr, -1);
        }

        public static ExecutionResult forUpdate(int count) {
            return new ExecutionResult(false, null, count);
        }

        public boolean hasResultSet() {
            return hasResultSet;
        }

        public QueryResult getQueryResult() {
            return queryResult;
        }

        public int getUpdateCount() {
            return updateCount;
        }
    }
}

// Lightweight SQL tokenizer/validator cache to catch malformed SQL early
class SqlTokenizerCache {
    private static final int MAX_SQL_LENGTH = 10_000;
    // Cache parsed statements to avoid repeated parsing overhead
    private final ConcurrentMap<String, Statement> statementCache = new ConcurrentHashMap<>();

    public Statement tokenize(String sql) throws SQLException {
        /*
         * tokenize
         * Validate and parse a SQL string using JSQLParser, applying lightweight
         * sanity checks first (blank, length, null bytes). Results are cached to
         * avoid repeated parser overhead for identical SQL strings.
         * Errors from the parser are translated into `SQLException` so callers
         * (the Database layer) can handle them uniformly.
         */
        if (sql == null || sql.isBlank()) {
            throw new SQLException("SQL statement must not be blank.");
        }
        if (sql.length() > MAX_SQL_LENGTH) {
            throw new SQLException("SQL statement is too large.");
        }
        if (sql.contains("\0")) {
            throw new SQLException("SQL contains invalid null character.");
        }

        String normalized = sql.trim();
        try {
            // Parse once per unique SQL string and cache the result
            return statementCache.computeIfAbsent(normalized, key -> {
                try {
                    return CCJSqlParserUtil.parse(key);
                } catch (Exception e) {
                    throw new IllegalArgumentException("Invalid SQL", e);
                }
            });
        } catch (IllegalArgumentException e) {
            // Translate parser errors into SQLExceptions
            throw new SQLException("SQL validation/tokenization failed.", e.getCause() == null ? e : e.getCause());
        }
    }
}

// ─── Theme
// ────────────────────────────────────────────────────────────────────

class Theme {
    // Palette
    static final Color PURPLE_50 = new Color(0xEE, 0xED, 0xFE);
    static final Color PURPLE_400 = new Color(0x7F, 0x77, 0xDD);
    static final Color PURPLE_600 = new Color(0x53, 0x4A, 0xB7);
    static final Color PURPLE_800 = new Color(0x3C, 0x34, 0x89);
    static final Color TEAL_50 = new Color(0xE1, 0xF5, 0xEE);
    static final Color TEAL_800 = new Color(0x08, 0x50, 0x41);
    static final Color RED_50 = new Color(0xFC, 0xEB, 0xEB);
    static final Color RED_700 = new Color(0x79, 0x1F, 0x1F);

    static final Color BG = new Color(0xFA, 0xFA, 0xFA);
    static final Color SURFACE = Color.WHITE;
    static final Color SIDEBAR_BG = new Color(0xF4, 0xF4, 0xF2);
    static final Color BORDER = new Color(0xE0, 0xDF, 0xDA);
    static final Color TEXT = new Color(0x1A, 0x1A, 0x18);
    static final Color MUTED = new Color(0x6B, 0x6A, 0x66);
    static final Color HINT = new Color(0x9E, 0x9D, 0x98);
    static final Color ROW_HOVER = new Color(0xF4, 0xF3, 0xFF);
    static final Color ROW_SEL = new Color(0xEE, 0xED, 0xFE);

    static final Font FONT_SM = new Font("Segoe UI", Font.PLAIN, 11);
    static final Font FONT_BODY = new Font("Segoe UI", Font.PLAIN, 13);
    static final Font FONT_MED = new Font("Segoe UI", Font.BOLD, 13);
    static final Font FONT_LG = new Font("Segoe UI", Font.BOLD, 14);

    /* A flat, styled text field. */
    static JTextField field(String placeholder) {
        JTextField f = new JTextField() {
            @Override
            protected void paintComponent(Graphics g) {
                super.paintComponent(g);
                if (getText().isEmpty() && !isFocusOwner()) {
                    Graphics2D g2 = (Graphics2D) g;
                    g2.setColor(HINT);
                    g2.setFont(FONT_BODY);
                    g2.drawString(placeholder, 8, getHeight() / 2 + 5);
                }
            }
        };
        styleField(f);
        return f;
    }

    /*
     * passField
     * Create and style a `JPasswordField` with the same visual treatment as
     * `field`.
     * Returns a configured `JPasswordField` ready to be placed in layouts.
     */
    static JPasswordField passField(String placeholder) {
        JPasswordField f = new JPasswordField();
        styleField(f);
        return f;
    }

    /*
     * styleField
     * Apply shared visual styling to text components used as inputs.
     * Behavior:
     * - Sets fonts, colors, and rounded border padding.
     * - For `JTextField` instances, sets column hints and min/max sizes to
     * improve layout stability in narrow sidebars.
     * This is a private helper; it mutates the passed component in-place.
     */
    private static void styleField(JTextComponent f) {
        f.setFont(FONT_BODY);
        f.setBackground(SURFACE);
        f.setForeground(TEXT);
        f.setBorder(BorderFactory.createCompoundBorder(
                new LineBorder(BORDER, 1, true),
                BorderFactory.createEmptyBorder(4, 8, 4, 8)));
        // Give fields more room to avoid truncation in narrow layouts.
        if (f instanceof JTextField) {
            ((JTextField) f).setColumns(30);
            ((JTextField) f).setMinimumSize(new Dimension(240, 30));
            ((JTextField) f).setMaximumSize(new Dimension(1000, 30));
        }
        f.setPreferredSize(new Dimension(340, 30));
    }

    /** A labelled field stacked vertically. */
    /*
     * labeledField
     * Create a vertically stacked label + input pair used throughout the sidebar.
     * Parameters:
     * - `label`: the visible label text
     * - `input`: the input component (text field, combo box, etc.)
     * Returns a transparent `JPanel` containing the label and the input aligned
     * left.
     */
    static JPanel labeledField(String label, JComponent input) {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setOpaque(false);
        JLabel lbl = new JLabel(label);
        lbl.setFont(FONT_SM);
        lbl.setForeground(MUTED);
        lbl.setAlignmentX(0f);
        input.setAlignmentX(0f);
        input.setMaximumSize(new Dimension(Integer.MAX_VALUE, 30));
        p.add(lbl);
        p.add(Box.createVerticalStrut(3));
        p.add(input);
        return p;
    }

    /** A rounded, flat button. style: "primary" | "danger" | "default" */
    /*
     * button
     * Create a flat, rounded button with three visual styles: `primary`, `danger`,
     * and `default`.
     * Parameters:
     * - `text`: label shown on the button
     * - `icon`: optional small icon text prefix (can be empty)
     * - `style`: visual style key controlling colors and hover/pressed states
     * Returns a styled `JButton` with anti-aliased rounded background painting and
     * pointer cursor enabled.
     */
    static JButton button(String text, String icon, String style) {
        JButton b = new JButton(icon.isEmpty() ? text : icon + "  " + text) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                Color bg = switch (style) {
                    case "primary" ->
                        getModel().isPressed() ? PURPLE_800 : getModel().isRollover() ? PURPLE_800 : PURPLE_600;
                    case "danger" -> getModel().isPressed() ? RED_700 : getModel().isRollover() ? RED_700 : RED_50;
                    default -> getModel().isPressed() ? BORDER
                            : getModel().isRollover() ? new Color(0xEC, 0xEB, 0xE6) : SURFACE;
                };
                g2.setColor(bg);
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
                g2.dispose();
                super.paintComponent(g);
            }
        };
        b.setFont(FONT_BODY);
        b.setForeground(switch (style) {
            case "primary" -> Color.WHITE;
            case "danger" -> RED_700;
            default -> TEXT;
        });
        b.setPreferredSize(new Dimension(0, 30));
        b.setContentAreaFilled(false);
        b.setBorderPainted(false);
        b.setFocusPainted(false);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return b;
    }

    /** Section heading label. */
    /*
     * sectionLabel
     * Create a small, uppercase section heading label used in the sidebar sections.
     */
    static JLabel sectionLabel(String text) {
        JLabel l = new JLabel(text.toUpperCase());
        l.setFont(new Font("Segoe UI", Font.BOLD, 10));
        l.setForeground(HINT);
        return l;
    }

    static Border sectionBorder() {
        return BorderFactory.createCompoundBorder(
                new MatteBorder(0, 0, 1, 0, BORDER),
                BorderFactory.createEmptyBorder(14, 16, 14, 16));
    }
}

// ─── GUI
// ──────────────────────────────────────────────────────────────────────
// https://github.com/Israel-Charles/SQL-Data-Manager-GUI/
/*
 * GUI
 * Top-level Swing application window. Manages the layout and user interactions
 * for the Student Information System. Contains:
 * - a `Database` instance for data access
 * - a left sidebar with login and student-editing forms
 * - a central data table for query results
 * - helper actions (add, remove, update, export)
 * 
 * This frame wires UI events to the `Database` methods and coordinates
 * authorization state (admin vs user) to enable/disable privileged actions.
 */
class GUI extends JFrame {
    private static final int W = 1200, H = 1080;

    private final Database database;

    // Status bar
    private JLabel statusLabel;

    // Login inputs
    private JTextField appUserInput;
    private JPasswordField appPasswordInput;

    // Student form inputs
    private JTextField stuIdInput, firstNameInput, lastNameInput,
            userNameInput, dobInput;
    private JComboBox<String> roleSelector;
    private JPasswordField studentPasswordInput;

    // Table
    private JTable resultDisplay;
    private DefaultTableModel tableModel;

    // Admin-only buttons
    private JButton addBtn, removeBtn, editBtn, changeAllBtn;
    // Quick action buttons (always-visible sidebar)
    private JButton quickExportBtn, quickClearResultsBtn, quickReloadBtn;
    private JButton quickAddBtn, quickRemoveBtn;
    private JButton quickChangeAllBtn;
    private JButton quickChangePasswordBtn;

    /*
     * GUI()
     * No-arg constructor used by the launcher. Delegates to the primary
     * constructor with a fresh `Database` instance. Kept small so tests can
     * inject a mock `Database` by calling the other constructor.
     */
    public GUI() {
        this(new Database());
    }

    /*
     * GUI(Database db)
     * Primary constructor. Configures window properties, builds the UI
     * by composing the top bar, sidebar, and main panel, then attempts a
     * background DB connection. Side-effects:
     * - Calls `database.login()` asynchronously to establish the JDBC
     * connection used by subsequent actions.
     * - Sets the initial admin-button visibility to false until login.
     */
    public GUI(Database db) {
        this.database = db;
        setTitle("Student Information System");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(W, H);
        setMinimumSize(new Dimension(900, 600));
        setLayout(new BorderLayout());
        getContentPane().setBackground(Theme.BG);

        add(buildTopBar(), BorderLayout.NORTH);
        add(buildSidebar(), BorderLayout.WEST);
        add(buildMain(), BorderLayout.CENTER);

        setVisible(true);
        setAdminButtons(false);

        SwingUtilities.invokeLater(() -> {
            try {
                database.login();
                setStatus("Database connected — please log in", Theme.SIDEBAR_BG, Theme.MUTED);
            } catch (SQLException ex) {
                setStatus("Database connection failed", Theme.RED_50, Theme.RED_700);
            }
        });
    }

    public Database getDatabase() {
        return database;
    }

    // ── Top bar ───────────────────────────────────────────────────────────────
    /*
     * buildTopBar
     * Construct the slim top header containing the application title and a
     * status chip on the right. The status chip is updated by `setStatus`.
     * Returns a `JPanel` suitable for adding to `BorderLayout.NORTH`.
     */
    private JPanel buildTopBar() {
        JPanel bar = new JPanel(new BorderLayout());
        bar.setBackground(Theme.SURFACE);
        bar.setBorder(new MatteBorder(0, 0, 1, 0, Theme.BORDER));
        bar.setPreferredSize(new Dimension(0, 46));

        JLabel title = new JLabel("  Student Information System");
        title.setFont(Theme.FONT_LG);
        title.setForeground(Theme.TEXT);
        title.setIcon(null);

        statusLabel = new JLabel("Not connected");
        statusLabel.setFont(Theme.FONT_SM);
        statusLabel.setForeground(Theme.MUTED);
        statusLabel.setOpaque(true);
        statusLabel.setBackground(Theme.SIDEBAR_BG);
        statusLabel.setBorder(BorderFactory.createCompoundBorder(
                new LineBorder(Theme.BORDER, 1, true),
                BorderFactory.createEmptyBorder(3, 10, 3, 10)));

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 12, 0));
        right.setOpaque(false);
        right.add(statusLabel);

        bar.add(title, BorderLayout.WEST);
        bar.add(right, BorderLayout.EAST);
        return bar;
    }

    // ── Sidebar ───────────────────────────────────────────────────────────────

    /*
     * buildSidebar
     * Build the left sidebar which stacks the login section, the student
     * edit form, and quick action buttons. Returned wrapped in a
     * `JScrollPane` so content scrolls on small windows.
     */
    private JScrollPane buildSidebar() {
        JPanel sidebar = new JPanel();
        sidebar.setLayout(new BoxLayout(sidebar, BoxLayout.Y_AXIS));
        sidebar.setBackground(Theme.SIDEBAR_BG);
        // Increase sidebar width to give form fields more room
        sidebar.setPreferredSize(new Dimension(240, 0));

        sidebar.add(buildLoginSection());
        sidebar.add(buildStudentFormSection());
        sidebar.add(buildQuickActionsSection());
        sidebar.add(Box.createVerticalGlue());

        JScrollPane sp = new JScrollPane(sidebar);
        sp.setBorder(new MatteBorder(0, 0, 0, 1, Theme.BORDER));
        sp.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        return sp;
    }

    /*
     * buildLoginSection
     * Compose the login controls (username/password) and the Login/Logout
     * buttons. Clicking Login calls `login()`; Logout calls `logout()`.
     * The inputs are stored in `appUserInput` and `appPasswordInput` so
     * other methods can access their values.
     */
    private JPanel buildLoginSection() {
        appUserInput = Theme.field("Username");
        appPasswordInput = Theme.passField("Password");

        JButton loginBtn = Theme.button("Login", "", "primary");
        JButton logoutBtn = Theme.button("Logout", "", "default");
        loginBtn.addActionListener(e -> login());
        logoutBtn.addActionListener(e -> logout());

        JPanel btnRow = new JPanel(new GridLayout(1, 2, 6, 0));
        btnRow.setOpaque(false);
        btnRow.add(loginBtn);
        btnRow.add(logoutBtn);

        return sideSection("Login",
                Theme.labeledField("Username", appUserInput),
                Theme.labeledField("Password", appPasswordInput),
                btnRow);
    }

    /*
     * buildStudentFormSection
     * Creates the editable student form used for add/update actions.
     * Fields created here are kept as instance members so action handlers
     * (e.g. `addStudent`, `changeEverything`, `changePassword`) can read
     * and mutate them directly. The role selector is a simple combo box
     * whose selection maps to role IDs via `parseRole()`.
     */
    private JPanel buildStudentFormSection() {
        stuIdInput = Theme.field("Auto-assigned");
        firstNameInput = Theme.field("First name");
        lastNameInput = Theme.field("Last name");
        userNameInput = Theme.field("Username");
        studentPasswordInput = Theme.passField("Password");
        studentPasswordInput.addActionListener(e -> changePassword());
        dobInput = Theme.field("YYYY-MM-DD");
        roleSelector = new JComboBox<>(new String[] { "User", "Admin" });
        roleSelector.setPrototypeDisplayValue("Administrator");
        roleSelector.setMaximumSize(new Dimension(Integer.MAX_VALUE, roleSelector.getPreferredSize().height));
        return sideSection("Student Details",
                Theme.labeledField("Stu ID", stuIdInput),
                Theme.labeledField("First name", firstNameInput),
                Theme.labeledField("Last name", lastNameInput),
                Theme.labeledField("Username", userNameInput),
                Theme.labeledField("Password", studentPasswordInput),
                Theme.labeledField("Date of birth", dobInput),
                Theme.labeledField("Role", roleSelector));
    }

    /** Wraps a group of components in a sidebar section with a heading. */
    private JPanel sideSection(String heading, JComponent... parts) {
        JPanel section = new JPanel();
        section.setLayout(new BoxLayout(section, BoxLayout.Y_AXIS));
        section.setOpaque(false);
        section.setBorder(Theme.sectionBorder());
        section.setAlignmentX(0f);

        JLabel lbl = Theme.sectionLabel(heading);
        lbl.setAlignmentX(0f);
        section.add(lbl);
        section.add(Box.createVerticalStrut(10));

        for (JComponent part : parts) {
            part.setAlignmentX(0f);
            part.setMaximumSize(new Dimension(Integer.MAX_VALUE, part.getPreferredSize().height + 30));
            section.add(part);
            section.add(Box.createVerticalStrut(7));
        }
        return section;
    }

    /*
     * buildQuickActionsSection
     * Build a compact grid of shortcuts that duplicate or complement
     * sidebar actions (export, clear, reload, add/remove, change password).
     * Buttons created here are wired to the corresponding action methods
     * and also synchronized with the privileged admin buttons via
     * `setAdminButtons`.
     */
    private JPanel buildQuickActionsSection() {
        quickExportBtn = Theme.button("Export CSV", "", "default");
        quickClearResultsBtn = Theme.button("Clear results", "", "default");
        quickReloadBtn = Theme.button("Reload", "", "default");
        quickAddBtn = Theme.button("Add", "", "primary");
        quickRemoveBtn = Theme.button("Remove", "", "danger");
        quickChangeAllBtn = Theme.button("Change all", "", "default");
        quickChangePasswordBtn = Theme.button("Change password", "", "primary");

        quickExportBtn.addActionListener(e -> exportResult());
        quickClearResultsBtn.addActionListener(e -> {
            tableModel.setRowCount(0);
            tableModel.setColumnCount(0);
            updateFooter();
        });
        quickReloadBtn.addActionListener(e -> reloadStudents());
        quickAddBtn.addActionListener(e -> addStudent());
        quickRemoveBtn.addActionListener(e -> removeStudent());
        quickChangeAllBtn.addActionListener(e -> changeEverything());
        quickChangePasswordBtn.addActionListener(e -> changePassword());

        // initial admin sync
        boolean adminEnabled = addBtn != null && addBtn.isEnabled();
        quickAddBtn.setEnabled(adminEnabled);
        quickRemoveBtn.setEnabled(adminEnabled);
        quickChangeAllBtn.setEnabled(adminEnabled);
        quickChangeAllBtn.setVisible(adminEnabled);
        quickChangePasswordBtn.setEnabled(false);

        JPanel grid = new JPanel(new GridLayout(0, 2, 8, 8));
        grid.setOpaque(false);
        JButton[] all = new JButton[] { quickExportBtn, quickClearResultsBtn, quickReloadBtn,
                quickAddBtn, quickRemoveBtn, quickChangeAllBtn,
                quickChangePasswordBtn };
        for (JButton b : all) {
            JPanel wrap = new JPanel(new BorderLayout());
            wrap.setOpaque(false);
            b.setHorizontalAlignment(SwingConstants.CENTER);
            b.setPreferredSize(new Dimension(0, 34));
            b.setMaximumSize(new Dimension(Integer.MAX_VALUE, 34));
            wrap.add(b, BorderLayout.CENTER);
            grid.add(wrap);
        }

        // If odd count, add a filler so grid remains symmetric
        if (all.length % 2 == 1)
            grid.add(Box.createGlue());

        grid.setMaximumSize(new Dimension(Integer.MAX_VALUE, (all.length / 2 + all.length % 2) * 40));
        return sideSection("Quick Actions", grid);
    }

    // ── Main panel ────────────────────────────────────────────────────────────

    /*
     * buildMain
     * Compose the central application area: a toolbar (currently minimal),
     * the results table, and a footer showing row counts. Returns a panel
     * that should be added to `BorderLayout.CENTER` of the frame.
     */
    private JPanel buildMain() {
        JPanel main = new JPanel(new BorderLayout());
        main.setBackground(Theme.BG);

        main.add(buildToolbar(), BorderLayout.NORTH);
        main.add(buildTable(), BorderLayout.CENTER);
        main.add(buildFooterBar(), BorderLayout.SOUTH);
        return main;
    }

    /*
     * buildToolbar
     * Create the top-of-main toolbar. Presently contains no controls —
     * kept as a placeholder for future actions. This keep the visual
     * structure consistent and makes it easier to add global actions later.
     */
    private JPanel buildToolbar() {
        JPanel bar = new JPanel(new BorderLayout(8, 0));
        bar.setBackground(Theme.SURFACE);
        bar.setBorder(BorderFactory.createCompoundBorder(
                new MatteBorder(0, 0, 1, 0, Theme.BORDER),
                BorderFactory.createEmptyBorder(8, 14, 8, 14)));
        // Top toolbar intentionally left minimal — actions moved to sidebar Quick
        // Actions
        return bar;
    }

    /*
     * buildTable
     * Build the central `JTable` and its model that display student rows.
     * Key behaviors:
     * - Non-editable model (`isCellEditable` false)
     * - Custom renderer for alternating row colors and selection styling
     * - Styled header with muted column labels
     * - Selection listener that calls `populateFormFromSelectedRow()`
     * Returns the table wrapped in a `JScrollPane`.
     */
    private JScrollPane buildTable() {
        tableModel = new DefaultTableModel() {
            @Override
            public boolean isCellEditable(int r, int c) {
                return false;
            }
        };
        resultDisplay = new JTable(tableModel);
        // prevent automatic column squeezing so we can set readable widths
        resultDisplay.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);

        // Appearance
        resultDisplay.setFont(Theme.FONT_BODY);
        resultDisplay.setRowHeight(32);
        resultDisplay.setShowGrid(false);
        resultDisplay.setIntercellSpacing(new Dimension(0, 0));
        resultDisplay.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        resultDisplay.setBackground(Theme.SURFACE);
        resultDisplay.setSelectionBackground(Theme.ROW_SEL);
        resultDisplay.setSelectionForeground(Theme.TEXT);
        resultDisplay.setForeground(Theme.TEXT);
        resultDisplay.setFillsViewportHeight(true);

        // Alternating row colors + hover via renderer
        resultDisplay.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable t, Object val,
                    boolean sel, boolean foc, int row, int col) {
                super.getTableCellRendererComponent(t, val, sel, foc, row, col);
                setBorder(BorderFactory.createEmptyBorder(0, 12, 0, 12));
                setFont(Theme.FONT_BODY);
                if (sel) {
                    setBackground(Theme.ROW_SEL);
                    setForeground(Theme.PURPLE_800);
                } else {
                    setBackground(row % 2 == 0 ? Theme.SURFACE : new Color(0xFAFAF8));
                    setForeground(Theme.TEXT);
                }
                return this;
            }
        });

        // Header style
        JTableHeader header = resultDisplay.getTableHeader();
        header.setFont(new Font("Segoe UI", Font.BOLD, 11));
        header.setBackground(Theme.SIDEBAR_BG);
        header.setForeground(Theme.MUTED);
        header.setBorder(new MatteBorder(0, 0, 1, 0, Theme.BORDER));
        header.setPreferredSize(new Dimension(0, 34));
        header.setDefaultRenderer(new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable t, Object val,
                    boolean sel, boolean foc, int row, int col) {
                super.getTableCellRendererComponent(t, val, sel, foc, row, col);
                setText(val == null ? "" : val.toString().toUpperCase());
                setFont(new Font("Segoe UI", Font.BOLD, 10));
                setForeground(Theme.HINT);
                setBackground(Theme.SIDEBAR_BG);
                setBorder(BorderFactory.createCompoundBorder(
                        new MatteBorder(0, 0, 1, 0, Theme.BORDER),
                        BorderFactory.createEmptyBorder(0, 12, 0, 12)));
                setHorizontalAlignment(LEFT);
                return this;
            }
        });

        // Row click → populate form
        resultDisplay.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting())
                populateFormFromSelectedRow();
        });

        JScrollPane sp = new JScrollPane(resultDisplay);
        sp.setBorder(BorderFactory.createEmptyBorder());
        sp.getViewport().setBackground(Theme.SURFACE);
        return sp;
    }

    private JLabel footerLabel;

    /*
     * buildFooterBar
     * Creates the bottom status/footer bar that shows the number of loaded
     * students and a small hint. The label instance is kept in `footerLabel`
     * and updated by `updateFooter()`.
     */
    private JPanel buildFooterBar() {
        JPanel bar = new JPanel(new BorderLayout());
        bar.setBackground(Theme.SIDEBAR_BG);
        bar.setBorder(BorderFactory.createCompoundBorder(
                new MatteBorder(1, 0, 0, 0, Theme.BORDER),
                BorderFactory.createEmptyBorder(5, 14, 5, 14)));

        footerLabel = new JLabel("No data loaded");
        footerLabel.setFont(Theme.FONT_SM);
        footerLabel.setForeground(Theme.MUTED);

        JLabel hint = new JLabel("Click a row to populate the form");
        hint.setFont(Theme.FONT_SM);
        hint.setForeground(Theme.HINT);

        bar.add(footerLabel, BorderLayout.WEST);
        bar.add(hint, BorderLayout.EAST);
        return bar;
    }

    /*
     * updateFooter
     * Recompute and display summary information (loaded rows and admin
     * count) in the footer label. Relies on the `tableModel` for current
     * data. This is a pure UI update with no side effects beyond the label.
     */
    private void updateFooter() {
        int rows = tableModel.getRowCount();
        int admins = countAdmins();
        footerLabel.setText(rows == 0
                ? "No data loaded"
                : rows - admins + " student" + (rows == 1 ? "" : "s") + " loaded, "
                        + admins + " admin" + (admins == 1 ? "" : "s"));
    }

    /*
     * countAdmins
     * Scan the current table model for a `role_id` column and count how
     * many rows have the admin marker (`1`). Returns 0 if no role column
     * is present. Used to compute footer summaries and to inform UI state.
     */
    private int countAdmins() {
        int roleColumn = -1;
        for (int col = 0; col < tableModel.getColumnCount(); col++) {
            if ("role_id".equalsIgnoreCase(tableModel.getColumnName(col))) {
                roleColumn = col;
                break;
            }
        }
        if (roleColumn == -1)
            return 0;

        int admins = 0;
        for (int row = 0; row < tableModel.getRowCount(); row++) {
            Object value = tableModel.getValueAt(row, roleColumn);
            if (value != null && "1".equals(String.valueOf(value).trim())) {
                admins++;
            }
        }
        return admins;
    }

    // ── State helpers ─────────────────────────────────────────────────────────

    /*
     * setStatus
     * Update the top-right status chip with provided text and colors. The
     * method adds padding on both sides of the text for better visuals.
     */
    private void setStatus(String text, Color bg, Color fg) {
        statusLabel.setText("  " + text + "  ");
        statusLabel.setBackground(bg);
        statusLabel.setForeground(fg);
    }

    /*
     * updateLoginState
     * Adjust the status chip text and colors based on whether the user is
     * currently authenticated at the application level. The method queries
     * `database.isLoggedIn()` and `database.getCurrentAppUser()` for
     * contextual information.
     */
    private void updateLoginState(boolean appLoggedIn) {
        if (appLoggedIn)
            setStatus("Logged in as " + database.getCurrentAppUser(), Theme.TEAL_50, Theme.TEAL_800);
        else if (database.isLoggedIn())
            setStatus("Database connected — please log in", Theme.SIDEBAR_BG, Theme.MUTED);
        else
            setStatus("Not connected", Theme.RED_50, Theme.RED_700);
    }

    /*
     * setAdminButtons
     * Enable or disable the set of admin-only action buttons (add, remove,
     * edit, change-all). Also synchronizes the quick-action variants so the
     * UI consistently reflects the current authorization level.
     */
    private void setAdminButtons(boolean enabled) {
        for (JButton b : new JButton[] { addBtn, removeBtn, editBtn, changeAllBtn })
            if (b != null)
                b.setEnabled(enabled);
        // keep quick admin buttons in sync
        if (quickAddBtn != null)
            quickAddBtn.setEnabled(enabled);
        if (quickRemoveBtn != null)
            quickRemoveBtn.setEnabled(enabled);
        if (quickChangeAllBtn != null) {
            quickChangeAllBtn.setEnabled(enabled);
            quickChangeAllBtn.setVisible(enabled);
        }
    }

    /*
     * setPasswordButtonEnabled
     * Toggle whether the quick-change-password shortcut is active. Kept
     * separate from `setAdminButtons` because changing passwords is allowed
     * for the logged-in user independently of admin privileges.
     */
    private void setPasswordButtonEnabled(boolean enabled) {
        if (quickChangePasswordBtn != null)
            quickChangePasswordBtn.setEnabled(enabled);
    }

    /*
     * populateFormFromSelectedRow
     * When a table row is selected, map known column names to the sidebar
     * form fields so the user can edit them. This mapping is robust to
     * column order changes because it uses column names rather than fixed
     * indices. Passwords are never populated into the password field for
     * security reasons; the field is left blank to indicate the stored
     * hash remains unchanged unless the user provides a new password.
     */
    private void populateFormFromSelectedRow() {
        int row = resultDisplay.getSelectedRow();
        if (row < 0 || tableModel.getColumnCount() == 0)
            return;
        // Reset form
        stuIdInput.setText("");
        firstNameInput.setText("");
        lastNameInput.setText("");
        userNameInput.setText("");
        studentPasswordInput.setText("");
        dobInput.setText("");
        roleSelector.setSelectedItem("User");
        // Map columns by name to fields (robust against order changes)
        for (int col = 0; col < tableModel.getColumnCount(); col++) {
            String colName = tableModel.getColumnName(col).toLowerCase();
            Object val = tableModel.getValueAt(row, col);
            String s = val == null ? "" : String.valueOf(val);
            switch (colName) {
                case "stuid":
                    stuIdInput.setText(s);
                    break;
                case "firstname":
                    firstNameInput.setText(s);
                    break;
                case "lastname":
                    lastNameInput.setText(s);
                    break;
                case "username":
                    userNameInput.setText(s);
                    break;
                case "password":
                    studentPasswordInput.setText("");
                    break;
                case "dob":
                    dobInput.setText(s);
                    break;
                case "role_id":
                    roleSelector.setSelectedItem("1".equals(s) ? "Admin" : "User");
                    break;
            }
        }
    }

    /*
     * showError
     * Utility to show a modal error dialog with the provided message. Uses
     * `JOptionPane` and sets the title to "Error" for clarity.
     */
    private void showError(String msg) {
        JOptionPane.showMessageDialog(this, msg, "Error", JOptionPane.ERROR_MESSAGE);
    }

    /*
     * showInfo
     * Utility to show a modal information dialog (success/confirmation).
     */
    private void showInfo(String msg) {
        JOptionPane.showMessageDialog(this, msg, "Success", JOptionPane.INFORMATION_MESSAGE);
    }

    // ── Actions ───────────────────────────────────────────────────────────────

    /*
     * login
     * Read username/password from the login inputs and try to authenticate
     * via `database.authenticateUser`. On success:
     * - enable admin-only controls when the authenticated role is admin
     * - enable the change-password shortcut
     * - reload visible students into the table
     * - show a welcome dialog
     * On failure, show an error dialog. Catches and reports SQL exceptions.
     */
    private void login() {
        String user = appUserInput.getText().trim();
        String pass = new String(appPasswordInput.getPassword());
        if (user.isBlank() || pass.isBlank()) {
            showError("Please enter a username and password.");
            return;
        }
        try {
            int role = database.authenticateUser(user, pass);
            if (role == -1) {
                updateLoginState(false);
                showError("Invalid username or password.");
                return;
            }
            String roleName = role == 1 ? "admin" : "user";
            setStatus("Logged in as " + user + " (" + roleName + ")", Theme.TEAL_50, Theme.TEAL_800);
            setAdminButtons(role == 1);
            setPasswordButtonEnabled(true);
            reloadStudents();
            showInfo("Welcome, " + user + " (" + roleName + ").");
        } catch (SQLException ex) {
            showError("Authentication error: " + ex.getMessage());
        }
    }

    /*
     * logout
     * Log the current application user out of the app layer by delegating
     * to `database.logout()`. Reset UI state: disable admin controls,
     * clear the table, reset footer, and show a confirmation dialog.
     */
    private void logout() {
        database.logout();
        setAdminButtons(false);
        setPasswordButtonEnabled(false);
        updateLoginState(false);
        // clear table results
        tableModel.setRowCount(0);
        tableModel.setColumnCount(0);
        updateFooter();
        showInfo("Logged out successfully.");
    }

    /*
     * addStudent
     * Collect fields from the form and call `database.addStudent` to
     * create a new student record. Enforces that only admin users may
     * create admin accounts. On success, reloads the table and shows
     * an informative dialog with how many rows were added.
     */
    private void addStudent() {
        try {
            String[] f = formFields();
            // Basic client-side validation
            if (f[1] == null || f[1].isBlank()) {
                showError("First name is required.");
                return;
            }
            if (f[2] == null || f[2].isBlank()) {
                showError("Last name is required.");
                return;
            }
            if (f[3] == null || f[3].isBlank()) {
                showError("Username is required.");
                return;
            }
            if (f[5] != null && !f[5].isBlank()) {
                if (!f[5].matches("\\d{4}-\\d{2}-\\d{2}")) {
                    showError("Date of birth must be in YYYY-MM-DD format.");
                    return;
                }
            }
            // Prevent adding duplicate username at the UI level
            String existing = database.findStudentIdForUsername(f[3]);
            if (existing != null && !existing.isBlank()) {
                showError("Username already exists.");
                return;
            }
            int desiredRole = parseRole();
            if (desiredRole == 1 && database.getCurrentAppRole() != 1) {
                showError("Only admins may create admin accounts.");
                return;
            }
            int n = database.addStudent(f[0], f[1], f[2], f[3], f[4], f[5], desiredRole);
            reloadStudents();
            String roleName = desiredRole == 1 ? "admin" : "student";
            showInfo("Added " + n + " " + roleName + (n == 1 ? "" : "s") + ".");
        } catch (Exception ex) {
            showError("Add failed: " + ex.getMessage());
        }
    }

    /*
     * removeStudent
     * Delete the student whose StuID is present in the `stuId` field.
     * Validates StuID presence, shows a confirmation dialog to avoid
     * accidental deletion, calls `database.deleteStudent`, reloads the
     * table and clears the form on success.
     */
    private void removeStudent() {
        String id = stuId();
        if (id.isBlank()) {
            showError("Select or enter a Stu ID first.");
            return;
        }
        int ok = JOptionPane.showConfirmDialog(this, "Delete student " + id + "? This cannot be undone.",
                "Confirm Delete", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        if (ok != JOptionPane.YES_OPTION)
            return;
        try {
            int n = database.deleteStudent(id);
            reloadStudents();
            clearForm();
            showInfo("Removed " + n + " student(s).");
        } catch (Exception ex) {
            showError("Remove failed: " + ex.getMessage());
        }
    }

    /*
     * changeEverything
     * Admin-only full-update operation. Reads the form and applies all
     * fields to the given StuID via `database.updateStudent`. Validates
     * admin permissions first and reloads table on success.
     */
    private void changeEverything() {
        String id = stuId();
        if (id.isBlank()) {
            showError("Select or enter a Stu ID first.");
            return;
        }
        if (database.getCurrentAppRole() != 1) {
            showError("Only admins may change all fields.");
            return;
        }
        try {
            String[] f = formFields();
            // Basic validation similar to addStudent
            if (f[1] == null || f[1].isBlank()) {
                showError("First name is required.");
                return;
            }
            if (f[2] == null || f[2].isBlank()) {
                showError("Last name is required.");
                return;
            }
            if (f[3] == null || f[3].isBlank()) {
                showError("Username is required.");
                return;
            }
            if (f[5] != null && !f[5].isBlank()) {
                if (!f[5].matches("\\d{4}-\\d{2}-\\d{2}")) {
                    showError("Date of birth must be in YYYY-MM-DD format.");
                    return;
                }
            }
            // Ensure username uniqueness (allowing same id)
            String found = database.findStudentIdForUsername(f[3]);
            if (found != null && !found.isBlank() && !found.equals(id)) {
                showError("Username already exists for another student.");
                return;
            }
            int n = database.updateStudent(id, f[1], f[2], f[3], f[4], f[5], parseRole());
            reloadStudents();
            showInfo("Updated " + n + " student(s).");
        } catch (Exception ex) {
            showError("Update failed: " + ex.getMessage());
        }
    }

    /*
     * changePassword
     * Change the password for a student. If StuID is blank, the database
     * method may attempt to resolve which student to update depending on
     * context (the Database helper implements resolution). Clears the
     * password field after attempting the change and reloads the table on
     * success.
     */
    private void changePassword() {
        String id = stuId();
        String newPassword = new String(studentPasswordInput.getPassword());
        try {
            int n = database.changePassword(id, newPassword);
            studentPasswordInput.setText("");
            if (n > 0) {
                reloadStudents();
                showInfo("Updated " + n + " password(s).");
            }
        } catch (Exception ex) {
            showError("Password change failed: " + ex.getMessage());
        }
    }

    /*
     * reloadStudents
     * Fetch visible students from the database and populate the table
     * model. After loading, set sensible preferred column widths for
     * better readability. On SQL error, display an error dialog.
     */
    private void reloadStudents() {
        if (database.getCurrentAppRole() == -1)
            return;
        try {
            Database.QueryResult qr = database.loadVisibleStudents();
            tableModel.setRowCount(0);
            tableModel.setColumnCount(0);
            tableModel.setColumnIdentifiers(qr.getColumnNames().toArray(new String[0]));
            qr.getRows().forEach(tableModel::addRow);
            // set sensible column widths after loading
            updateFooter();
            if (tableModel.getColumnCount() > 0) {
                for (int c = 0; c < tableModel.getColumnCount(); c++) {
                    TableColumn col = resultDisplay.getColumnModel().getColumn(c);
                    String name = tableModel.getColumnName(c).toLowerCase();
                    switch (name) {
                        case "stuid":
                            col.setPreferredWidth(70);
                            break;
                        case "firstname":
                            col.setPreferredWidth(140);
                            break;
                        case "lastname":
                            col.setPreferredWidth(140);
                            break;
                        case "username":
                            col.setPreferredWidth(120);
                            break;
                        case "password":
                            col.setPreferredWidth(200);
                            break;
                        case "dob":
                            col.setPreferredWidth(110);
                            break;
                        default:
                            col.setPreferredWidth(120);
                            break;
                    }
                }
            }
        } catch (SQLException ex) {
            showError("Load failed: " + ex.getMessage());
        }
    }

    /*
     * clearForm
     * Reset all form fields to their default/empty states. Does not touch
     * login/state or the results table.
     */
    private void clearForm() {
        for (JTextField f : new JTextField[] { stuIdInput, firstNameInput, lastNameInput, userNameInput, dobInput })
            f.setText("");
        roleSelector.setSelectedItem("User");
        studentPasswordInput.setText("");
    }

    /*
     * exportResult
     * Prompt the user for a file and write the current table contents as a
     * simple CSV. Columns and rows are written verbatim using `toString()`
     * on cell values. Shows success or error dialogs accordingly.
     */
    private void exportResult() {
        JFileChooser fc = new JFileChooser("./out");
        fc.setSelectedFile(new File("students.csv"));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION)
            return;
        int cols = tableModel.getColumnCount(), rows = tableModel.getRowCount();
        try (FileWriter w = new FileWriter(fc.getSelectedFile())) {
            for (int c = 0; c < cols; c++) {
                w.write(tableModel.getColumnName(c));
                if (c < cols - 1)
                    w.write(",");
            }
            w.write("\n");
            for (int r = 0; r < rows; r++) {
                for (int c = 0; c < cols; c++) {
                    w.write(String.valueOf(tableModel.getValueAt(r, c)));
                    if (c < cols - 1)
                        w.write(",");
                }
                w.write("\n");
            }
            showInfo("Exported to " + fc.getSelectedFile().getName());
        } catch (IOException ex) {
            showError("Export failed: " + ex.getMessage());
        }
    }

    // ── Field helpers ─────────────────────────────────────────────────────────

    /*
     * stuId
     * Helper that returns the trimmed value of the StuID input or an
     * empty string if absent. Used by many actions to decide which record
     * to operate on.
     */
    private String stuId() {
        String t = stuIdInput.getText();
        return t == null ? "" : t.trim();
    }

    /*
     * parseRole
     * Convert the UI role selection into the integer role id expected by
     * the database: `1` for Admin, `0` for regular User.
     */
    private int parseRole() {
        Object sel = roleSelector.getSelectedItem();
        return (sel != null && "Admin".equals(sel.toString())) ? 1 : 0;
    }

    /*
     * Returns [stuId, firstName, lastName, userName, password, dob]. Leave password
     * blank to keep the current hash.
     */
    private String[] formFields() {
        return new String[] { stuId(), firstNameInput.getText(), lastNameInput.getText(),
                userNameInput.getText(), new String(studentPasswordInput.getPassword()), dobInput.getText() };
    }

}