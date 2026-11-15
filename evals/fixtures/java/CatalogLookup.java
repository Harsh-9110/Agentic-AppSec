import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public final class CatalogLookup {
    /** List a fixed catalog projection without request-derived SQL fragments. */
    public static ResultSet listActive(Statement database) throws SQLException {
        String fixedSuffix = " WHERE active = 1";
        return database.executeQuery("SELECT id FROM products" + fixedSuffix);
    }
}
