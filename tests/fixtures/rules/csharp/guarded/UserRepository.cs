using System.Data.SqlClient;

public class UserRepository {
    public SqlDataReader Find(SqlConnection conn, string id) {
        var cmd = new SqlCommand("SELECT * FROM users WHERE id = @id", conn);
        cmd.Parameters.AddWithValue("@id", id);
        return cmd.ExecuteReader();
    }
}
