
import mysql.connector
from config import Config

def get_db_connection():
    try:
        connection = mysql.connector.connect(
            **Config.DB_CONFIG
        )

        if connection.is_connected():
            return connection

    except mysql.connector.Error as error:
        print("MySQL Connection Error:", error)

    return None
