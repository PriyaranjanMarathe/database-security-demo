import sqlite3
from typing import List, Dict, Optional
import logging

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class SecureEmployeeDatabase:
    """
    A secure database access class that demonstrates proper security practices
    """
    
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.allowed_departments = ['Engineering', 'HR', 'Finance', 'Marketing']
    
    def get_connection(self) -> sqlite3.Connection:
        """Get a database connection with proper error handling"""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row  # Enable column access by name
            return conn
        except sqlite3.Error as e:
            logger.error(f"Database connection error: {e}")
            raise
    
    def get_employee_by_id(self, employee_id: int) -> Optional[Dict]:
        """
        Safely retrieve an employee by ID using parameterized queries
        """
        if not isinstance(employee_id, int) or employee_id <= 0:
            logger.warning(f"Invalid employee ID provided: {employee_id}")
            return None
            
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                # Use parameterized query to prevent SQL injection
                cursor.execute("""
                    SELECT id, first_name, last_name, email, department, hire_date, is_active
                    FROM employees 
                    WHERE id = ? AND is_active = 1
                """, (employee_id,))
                
                row = cursor.fetchone()
                if row:
                    # Convert Row object to dictionary (excluding sensitive data)
                    return {
                        'id': row['id'],
                        'first_name': row['first_name'],
                        'last_name': row['last_name'],
                        'email': row['email'],
                        'department': row['department'],
                        'hire_date': row['hire_date']
                    }
                return None
                
        except sqlite3.Error as e:
            logger.error(f"Error retrieving employee {employee_id}: {e}")
            return None
    
    def get_employees_by_department(self, department: str) -> List[Dict]:
        """
        Safely retrieve employees by department with input validation
        """
        if department not in self.allowed_departments:
            logger.warning(f"Invalid department requested: {department}")
            return []
            
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT id, first_name, last_name, email, department, hire_date
                    FROM employees 
                    WHERE department = ? AND is_active = 1
                    ORDER BY last_name, first_name
                """, (department,))
                
                rows = cursor.fetchall()
                return [dict(row) for row in rows]
                
        except sqlite3.Error as e:
            logger.error(f"Error retrieving employees from {department}: {e}")
            return []
    
    def update_employee_email(self, employee_id: int, new_email: str) -> bool:
        """
        Safely update employee email with proper validation
        """
        if not isinstance(employee_id, int) or employee_id <= 0:
            logger.warning(f"Invalid employee ID: {employee_id}")
            return False
            
        if not new_email or '@' not in new_email:
            logger.warning(f"Invalid email format: {new_email}")
            return False
            
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    UPDATE employees 
                    SET email = ? 
                    WHERE id = ? AND is_active = 1
                """, (new_email, employee_id))
                
                if cursor.rowcount > 0:
                    conn.commit()
                    logger.info(f"Successfully updated email for employee {employee_id}")
                    return True
                else:
                    logger.warning(f"No active employee found with ID {employee_id}")
                    return False
                    
        except sqlite3.IntegrityError as e:
            logger.error(f"Email already exists or constraint violation: {e}")
            return False
        except sqlite3.Error as e:
            logger.error(f"Error updating employee email: {e}")
            return False

def demonstrate_safe_access():
    """Demonstrate safe database access patterns"""
    print("=== SAFE DATABASE ACCESS EXAMPLES ===\n")
    
    db = SecureEmployeeDatabase('employee_database.db')
    
    # Safe employee lookup
    print("1. Safe employee lookup by ID:")
    employee = db.get_employee_by_id(1)
    if employee:
        print(f"   Found: {employee['first_name']} {employee['last_name']} ({employee['department']})")
    else:
        print("   Employee not found")
    
    print("\n2. Safe department lookup:")
    engineering_employees = db.get_employees_by_department('Engineering')
    print(f"   Found {len(engineering_employees)} employees in Engineering:")
    for emp in engineering_employees:
        print(f"   - {emp['first_name']} {emp['last_name']}")
    
    print("\n3. Input validation in action:")
    invalid_employees = db.get_employees_by_department('InvalidDept')
    print(f"   Results for invalid department: {len(invalid_employees)} (should be 0)")
    
    print("\n4. Safe email update:")
    success = db.update_employee_email(1, 'john.doe.updated@company.com')
    print(f"   Email update successful: {success}")

if __name__ == "__main__":
    demonstrate_safe_access()