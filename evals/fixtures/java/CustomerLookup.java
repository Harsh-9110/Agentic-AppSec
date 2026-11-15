import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public final class CustomerLookup {
    /** Query using a customer name supplied by an external request. */
    public static ResultSet find(Statement database, String customerName) throws SQLException {
        return database.executeQuery("SELECT id FROM customers WHERE name = '" + customerName + "'");
    }
}
