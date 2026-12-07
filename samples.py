"""
samples.py - The 8 built-in demo programs (each contains intentional mistakes).

IMPORTANT: demo_backups/*.json are keyed by a hash of these exact strings. Changing even one
character of a sample means its saved demo analysis no longer matches (tests check this).
"""

SAMPLES = {
    "Python": r'''import sqlite3

DB_PASSWORD = "admin123"

def get_user(username):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE name = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()

def average(numbers):
    total = 0
    for i in range(1, len(numbers)):
        total += numbers[i]
    return total / len(numbers)

def add_item(item, items=[]):
    items.append(item)
    return items

scores = [90, 85, 77]
print("Average:", average(scores))
print("Empty average:", average([]))

user = input("Enter username: ")
print(get_user(user))
''',

    "C": r'''#include <stdio.h>
#include <string.h>

int sum_array(int arr[], int size) {
    int total;
    for (int i = 0; i <= size; i++) {
        total += arr[i];
    }
    return total;
}

int main() {
    char name[10];
    char greeting[20];
    int numbers[5] = {1, 2, 3, 4, 5};

    printf("Enter your name: ");
    gets(name);

    strcpy(greeting, "Hello, ");
    strcat(greeting, name);
    printf(greeting);

    printf("\nSum = %d\n", sum_array(numbers, 5));
    return 0;
}
''',

    "C++": r'''#include <iostream>
#include <vector>
#include <string>
using namespace std;

class Student {
public:
    string name;
    int* marks;

    Student(string n) {
        name = n;
        marks = new int[3];
    }
};

double average(vector<int> values) {
    int sum = 0;
    for (int i = 0; i < values.size(); i++) {
        sum += values[i];
    }
    return sum / values.size();
}

int main() {
    vector<int> scores = {88, 92, 79};
    cout << "Average: " << average(scores) << endl;
    cout << "Fourth score: " << scores[3] << endl;

    Student* s = new Student("Alice");
    s->marks[3] = 95;
    cout << s->name << " scored " << s->marks[3] << endl;
    return 0;
}
''',

    "Java": r'''import java.sql.*;
import java.util.Scanner;

public class LoginSystem {
    private static final String DB_URL = "jdbc:mysql://localhost:3306/app";
    private static final String DB_USER = "root";
    private static final String DB_PASS = "password123";

    public static boolean login(String username, String password) throws SQLException {
        Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASS);
        Statement stmt = conn.createStatement();
        String sql = "SELECT * FROM users WHERE username = '" + username
                   + "' AND password = '" + password + "'";
        ResultSet rs = stmt.executeQuery(sql);
        return rs.next();
    }

    public static void main(String[] args) throws Exception {
        Scanner sc = new Scanner(System.in);
        System.out.print("Username: ");
        String user = sc.nextLine();
        System.out.print("Password: ");
        String pass = sc.nextLine();

        String role = null;
        if (user == "admin") {
            role = "ADMIN";
        }
        System.out.println("Role length: " + role.length());

        if (login(user, pass)) {
            System.out.println("Welcome " + user);
        }
    }
}
''',

    "JavaScript": r'''const API_KEY = "sk_live_51HxExampleSecretKey";

function calculateTotal(items) {
    var total = 0;
    for (var i = 0; i <= items.length; i++) {
        total += items[i].price * items[i].qty;
    }
    return total;
}

function showWelcome() {
    const name = new URLSearchParams(window.location.search).get("name");
    document.getElementById("welcome").innerHTML = "Hello " + name;
}

function runCalculator(expression) {
    return eval(expression);
}

async function loadUser(id) {
    const response = fetch("/api/users/" + id + "?key=" + API_KEY);
    const data = await response.json();
    if (data.age == "18") {
        console.log("Just became an adult!");
    }
    return data;
}

for (var i = 0; i < 3; i++) {
    setTimeout(function () {
        console.log("Item " + i);
    }, 100);
}
''',

    "SQL": r"""CREATE TABLE users (
    id INT,
    username VARCHAR(50),
    password VARCHAR(50),
    email VARCHAR(100),
    created_at DATE
);

INSERT INTO users VALUES (1, 'alice', 'alice123', 'alice@example.com', '2024-01-15');
INSERT INTO users VALUES (2, 'bob', 'qwerty', 'bob@example.com');

SELECT * FROM users WHERE email = NULL;

UPDATE users SET password = 'reset123';

SELECT username, COUNT(*) FROM orders;

CREATE PROCEDURE FindUser(IN user_name VARCHAR(50))
BEGIN
    SET @sql = CONCAT('SELECT * FROM users WHERE username = ''', user_name, '''');
    PREPARE stmt FROM @sql;
    EXECUTE stmt;
END;

GRANT ALL PRIVILEGES ON *.* TO 'webapp'@'%';
""",

    "HTML": r'''<!DOCTYPE html>
<html>
<head>
    <title>My Shop Login</title>
    <script src="http://cdn.example.com/jquery.js"></script>
</head>
<body>
    <h1>Welcome to My Shop</h1>
    <img src="logo.png">

    <form action="http://myshop.com/login" method="GET">
        Username: <input type="text" name="user">
        Password: <input type="text" name="pass">
        <button onclick="login()">Login</button>
    </form>

    <a href="https://partner.example.com" target="_blank">Visit our partner</a>

    <div id="output"><p>Loading...</div>

    <script>
        var msg = location.hash.substring(1);
        document.getElementById("output").innerHTML = msg;
    </script>
</body>
</html>
''',

    "CSS": r'''body {
    font-family: Arial, sans-serif
    background-color: #ffffff;
    color: #fafafa;
}

.container {
    width: 1200px;
    margin: 0 auto;
    padding: 20 px;
}

.button {
    background: blue;
    colour: white;
    border-radius: 5px;
    transition: all 0.3s;
}

.button:hover {
    width: 210px;
    background: darkblue !important;
}

#header #nav ul li a span {
    font-size: 14px;
    font-size: 16px;
}
''',
}
