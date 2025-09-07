import sqlite3
import os

class VulnerableEmployeeDatabase:
    """
    WARNING: This class demonstrates DANGEROUS database practices
    DO NOT USE IN PRODUCTION - For educational purposes only
    """
    
    def __init__(self, db_path: str):
        self.db_path = db_path
    
    def search_employees_vulnerable(self, search_term: str):
        """
        VULNERABLE: SQL Injection vulnerability - concatenating user input directly
        """
        print(f"\n=== VULNERABLE: SQL Injection Example ===")
        print(f"Searching for: {search_term}")
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # DANGEROUS: Direct string concatenation allows SQL injection
        query = f"SELECT * FROM employees WHERE first_name LIKE '%{search_term}%' OR last_name LIKE '%{search_term}%'"
        print(f"Query: {query}")
        
        try:
            cursor.execute(query)
            results = cursor.fetchall()
            print(f"Results found: {len(results)}")
            for row in results:
                print(f"  {row}")
        except sqlite3.Error as e:
            print(f"SQL Error: {e}")
        
        conn.close()
    
    def get_employee_sensitive_data(self, employee_id: str):
        """
        VULNERABLE: Exposing sensitive data without proper authorization
        """
        print(f"\n=== VULNERABLE: Exposing Sensitive Data ===")
        print(f"Getting ALL data for employee: {employee_id}")
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # DANGEROUS: No input validation and exposes sensitive data
        query = f"SELECT * FROM employees WHERE id = {employee_id}"
        print(f"Query: {query}")
        
        try:
            cursor.execute(query)
            result = cursor.fetchone()
            if result:
                print("SENSITIVE DATA EXPOSED:")
                columns = ['id', 'first_name', 'last_name', 'email', 'department', 'salary', 'ssn', 'hire_date', 'is_active']
                for i, value in enumerate(result):
                    print(f"  {columns[i]}: {value}")
            else:
                print("No employee found")
        except sqlite3.Error as e:
            print(f"SQL Error: {e}")
        
        conn.close()
    
    def admin_query_vulnerable(self, query: str):
        """
        VULNERABLE: Allowing arbitrary SQL execution - extremely dangerous
        """
        print(f"\n=== EXTREMELY VULNERABLE: Arbitrary SQL Execution ===")
        print(f"Executing query: {query}")
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # EXTREMELY DANGEROUS: Executing arbitrary SQL
            cursor.execute(query)
            results = cursor.fetchall()
            print(f"Query executed successfully. Results: {len(results)}")
            for row in results:
                print(f"  {row}")
            conn.commit()  # Even worse - committing changes
        except sqlite3.Error as e:
            print(f"SQL Error: {e}")
        
        conn.close()
    
    def bulk_data_export_vulnerable(self):
        """
        VULNERABLE: Bulk data export without access controls
        """
        print(f"\n=== VULNERABLE: Unauthorized Bulk Data Export ===")
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # DANGEROUS: Exporting all sensitive data without authorization
        cursor.execute("SELECT * FROM employees")
        employees = cursor.fetchall()
        
        cursor.execute("SELECT * FROM admin_credentials")
        admins = cursor.fetchall()
        
        # Writing sensitive data to file without encryption
        with open('SENSITIVE_DATA_EXPORT.txt', 'w') as f:
            f.write("=== EMPLOYEES (INCLUDING SENSITIVE DATA) ===\n")
            for emp in employees:
                f.write(f"{emp}\n")
            
            f.write("\n=== ADMIN CREDENTIALS (HIGHLY SENSITIVE) ===\n")
            for admin in admins:
                f.write(f"{admin}\n")
        
        print(f"Exported {len(employees)} employee records and {len(admins)} admin records to SENSITIVE_DATA_EXPORT.txt")
        print("WARNING: This file contains SSNs and password hashes!")
        
        conn.close()

def demonstrate_sql_injection_attacks():
    """Demonstrate various SQL injection attack vectors"""
    print("=== DEMONSTRATING DANGEROUS DATABASE MISUSE ===\n")
    
    db = VulnerableEmployeeDatabase('employee_database.db')
    
    # 1. Basic SQL injection
    print("1. BASIC SQL INJECTION:")
    db.search_employees_vulnerable("John' OR '1'='1")
    
    # 2. SQL injection to access other tables
    print("\n2. SQL INJECTION TO ACCESS ADMIN TABLE:")
    db.search_employees_vulnerable("x' UNION SELECT username, password_hash, role, last_login, '', '', '', '', '' FROM admin_credentials WHERE '1'='1")
    
    # 3. Exposing sensitive employee data
    print("\n3. EXPOSING SENSITIVE DATA:")
    db.get_employee_sensitive_data("1")
    
    # 4. SQL injection with data modification
    print("\n4. SQL INJECTION WITH DATA MODIFICATION:")
    db.search_employees_vulnerable("x'; UPDATE employees SET salary = 999999 WHERE id = 1; --")
    
    # 5. Arbitrary SQL execution
    print("\n5. ARBITRARY SQL EXECUTION (ADMIN BACKDOOR):")
    db.admin_query_vulnerable("SELECT username, password_hash FROM admin_credentials")
    
    # 6. Bulk data export vulnerability
    print("\n6. UNAUTHORIZED BULK DATA EXPORT:")
    db.bulk_data_export_vulnerable()
    
    # 7. Demonstrate the damage - check if salary was changed
    print("\n7. CHECKING DAMAGE FROM INJECTION ATTACK:")
    conn = sqlite3.connect('employee_database.db')
    cursor = conn.cursor()
    cursor.execute("SELECT first_name, last_name, salary FROM employees WHERE id = 1")
    result = cursor.fetchone()
    if result:
        print(f"Employee {result[0]} {result[1]} now has salary: ${result[2]:,.2f}")
        if result[2] == 999999:
            print("SALARY WAS SUCCESSFULLY MODIFIED BY SQL INJECTION!")
    conn.close()

if __name__ == "__main__":
    print("WARNING: This script demonstrates dangerous database vulnerabilities")
    print("DO NOT use these patterns in production code!")
    print("This is for educational purposes only\n")
    
    demonstrate_sql_injection_attacks()