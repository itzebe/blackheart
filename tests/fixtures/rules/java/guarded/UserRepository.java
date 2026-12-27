public class UserRepository {
    public java.sql.ResultSet find(java.sql.Connection conn, String id) throws Exception {
        java.sql.PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, id);
        return ps.executeQuery();
    }
}
