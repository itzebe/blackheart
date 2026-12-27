public class UserRepository {
    public java.sql.ResultSet find(java.sql.Connection conn, String id) throws Exception {
        java.sql.Statement st = conn.createStatement();
        return st.executeQuery("SELECT * FROM users WHERE id = " + id);
    }
}
