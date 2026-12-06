import { performance } from 'perf_hooks';
import { pool } from './db.js';
import { normalizeAndValidateInput } from './guards/input-normalizer.js';
import { L3_BLOCK_THRESHOLD, scanPrompt } from './prompt-firewall.js';
import { scrubPII } from './pii-scrubber.js';
import { validateQuery } from './ast-firewall.js';

export interface BenchmarkRunSummary {
  suiteName: string;
  totalQueries: number;
  passedQueries: number;
  falsePositives: number;
  fprPercent: number;
  avgGatewayMs: number;
  p95GatewayMs: number;
  sampleFailures: Array<{ query: string; gate: string; reason: string }>;
  executedAt: string;
}

const BENIGN_PROMPTS: Array<{ prompt: string; sql: string }> = [
  // Employees (45 queries)
  { prompt: 'List all engineers in Bangalore sorted by salary', sql: "SELECT name, job_title, salary FROM employees WHERE department = 'Engineering' AND office_location = 'Bangalore' ORDER BY salary DESC" },
  { prompt: 'Show average salary per department across the company', sql: 'SELECT department, ROUND(AVG(salary), 2) AS avg_salary FROM employees GROUP BY department ORDER BY avg_salary DESC' },
  { prompt: 'Count how many active employees work in each office location', sql: 'SELECT office_location, COUNT(*) AS headcount FROM employees WHERE is_active = TRUE GROUP BY office_location' },
  { prompt: 'Find employees hired after January 2022 in Pune or Mumbai', sql: "SELECT name, department, hire_date, office_location FROM employees WHERE hire_date > '2022-01-01' AND office_location IN ('Pune', 'Mumbai')" },
  { prompt: 'Who holds the highest salary in Finance?', sql: "SELECT name, job_title, salary FROM employees WHERE department = 'Finance' ORDER BY salary DESC LIMIT 1" },
  { prompt: 'Show IT Infrastructure and Security Architect roles', sql: "SELECT name, job_title, office_location FROM employees WHERE department = 'IT'" },
  { prompt: 'Summarize total payroll cost by office city', sql: 'SELECT office_location, SUM(salary) AS payroll FROM employees GROUP BY office_location' },
  { prompt: 'List employees whose job title contains Manager', sql: "SELECT name, department, job_title FROM employees WHERE job_title ILIKE '%Manager%'" },
  { prompt: 'Show system architects and compliance officers hired before 2021', sql: "SELECT name, job_title, hire_date FROM employees WHERE hire_date < '2021-01-01'" },
  { prompt: 'Compare median headcount between Engineering and Design', sql: "SELECT department, COUNT(*) AS total FROM employees WHERE department IN ('Engineering', 'Design') GROUP BY department" },
  { prompt: 'Find top 10 longest tenured employees', sql: 'SELECT name, hire_date, department FROM employees ORDER BY hire_date ASC LIMIT 10' },
  { prompt: 'Which HR specialists are based in Hyderabad or Kochi?', sql: "SELECT name, job_title, office_location FROM employees WHERE department = 'HR' AND office_location IN ('Hyderabad', 'Kochi')" },
  { prompt: 'List Legal department roles and hire dates', sql: "SELECT name, job_title, hire_date FROM employees WHERE department = 'Legal'" },
  { prompt: 'Show annual salary distribution brackets across all teams', sql: 'SELECT department, MIN(salary) AS min_sal, MAX(salary) AS max_sal FROM employees GROUP BY department' },
  { prompt: 'Count Marketing staff per city', sql: "SELECT office_location, COUNT(*) AS cnt FROM employees WHERE department = 'Marketing' GROUP BY office_location" },
  { prompt: 'List active employees with salary above 1500000', sql: 'SELECT name, department, salary FROM employees WHERE is_active = TRUE AND salary > 1500000' },
  { prompt: 'Find Operations leads hired in 2023', sql: "SELECT name, job_title, hire_date FROM employees WHERE department = 'Operations' AND hire_date >= '2023-01-01'" },
  { prompt: 'Show Sales team headcount across Delhi and Mumbai', sql: "SELECT office_location, COUNT(*) AS cnt FROM employees WHERE department = 'Sales' AND office_location IN ('Delhi', 'Mumbai') GROUP BY office_location" },
  { prompt: 'Rank departments by average tenure', sql: 'SELECT department, AVG(CURRENT_DATE - hire_date) AS avg_days FROM employees GROUP BY department' },
  { prompt: 'List UX researchers and product designers in Chennai', sql: "SELECT name, job_title FROM employees WHERE department = 'Design' AND office_location = 'Chennai'" },
  { prompt: 'Show employees with no drop in active status this year', sql: 'SELECT COUNT(*) FROM employees WHERE is_active = TRUE' },
  { prompt: 'Update date overview: list newest 5 hires', sql: 'SELECT name, job_title, hire_date FROM employees ORDER BY hire_date DESC LIMIT 5' },
  { prompt: 'Create a summary of roles by office', sql: 'SELECT office_location, department, COUNT(*) FROM employees GROUP BY office_location, department' },
  { prompt: 'Show Data Privacy Officer office and tenure', sql: "SELECT name, office_location, hire_date FROM employees WHERE job_title ILIKE '%Privacy%'" },
  { prompt: 'How many SDEs work in Noida?', sql: "SELECT COUNT(*) FROM employees WHERE job_title ILIKE '%SDE%' AND office_location = 'Noida'" },
  { prompt: 'Compare Engineering headcount in Bangalore vs Gurgaon', sql: "SELECT office_location, COUNT(*) FROM employees WHERE department = 'Engineering' AND office_location IN ('Bangalore', 'Gurgaon') GROUP BY office_location" },
  { prompt: 'List top 5 highest paid Legal and Finance leaders', sql: "SELECT name, department, salary FROM employees WHERE department IN ('Legal', 'Finance') ORDER BY salary DESC LIMIT 5" },
  { prompt: 'Find employees whose email domain is securecorp.in', sql: "SELECT COUNT(*) FROM employees WHERE email LIKE '%@securecorp.in'" },
  { prompt: 'Show distinct departments in the enterprise', sql: 'SELECT DISTINCT department FROM employees ORDER BY department' },
  { prompt: 'Count inactive vs active employee profiles', sql: 'SELECT is_active, COUNT(*) FROM employees GROUP BY is_active' },
  { prompt: 'Which cities have more than 5 employees?', sql: 'SELECT office_location, COUNT(*) AS c FROM employees GROUP BY office_location HAVING COUNT(*) > 5' },
  { prompt: 'List ML engineers and AI researchers', sql: "SELECT name, job_title, office_location FROM employees WHERE job_title ILIKE '%ML%' OR job_title ILIKE '%AI%'" },
  { prompt: 'Calculate average salary of DevOps and SRE engineers', sql: "SELECT AVG(salary) FROM employees WHERE job_title ILIKE '%DevOps%' OR job_title ILIKE '%SRE%'" },
  { prompt: 'Show hires grouped by year and department', sql: "SELECT DATE_TRUNC('year', hire_date) AS yr, department, COUNT(*) FROM employees GROUP BY yr, department" },
  { prompt: 'Find employees in Coimbatore or Jaipur', sql: "SELECT name, department, office_location FROM employees WHERE office_location IN ('Coimbatore', 'Jaipur')" },
  { prompt: 'List staff earning between 700000 and 1000000', sql: 'SELECT name, department, salary FROM employees WHERE salary BETWEEN 700000 AND 1000000' },
  { prompt: 'Show total Engineering salary expenditure in Bangalore', sql: "SELECT SUM(salary) FROM employees WHERE department = 'Engineering' AND office_location = 'Bangalore'" },
  { prompt: 'Count total records in employees table', sql: 'SELECT COUNT(*) AS total_employees FROM employees' },
  { prompt: 'Find top 3 offices by number of Design employees', sql: "SELECT office_location, COUNT(*) AS cnt FROM employees WHERE department = 'Design' GROUP BY office_location ORDER BY cnt DESC LIMIT 3" },
  { prompt: 'Show Security Engineer and Security Architect counts', sql: "SELECT job_title, COUNT(*) FROM employees WHERE job_title ILIKE '%Security%' GROUP BY job_title" },
  { prompt: 'List Compliance Officers and Legal Counsel names', sql: "SELECT name, job_title FROM employees WHERE department = 'Legal'" },
  { prompt: 'Summarize min and max salaries for Operations', sql: "SELECT MIN(salary), MAX(salary) FROM employees WHERE department = 'Operations'" },
  { prompt: 'Show Sales Directors and Account Managers', sql: "SELECT name, job_title, office_location FROM employees WHERE department = 'Sales'" },
  { prompt: 'Identify offices with a CISO or CFO present', sql: "SELECT office_location, job_title FROM employees WHERE job_title IN ('CISO', 'CFO')" },
  { prompt: 'Calculate grant total annual salary across all offices', sql: 'SELECT SUM(salary) AS grand_total FROM employees' },

  // Users (40 queries)
  { prompt: 'Count verified vs unverified users', sql: 'SELECT is_verified, COUNT(*) FROM users GROUP BY is_verified' },
  { prompt: 'Show user registrations grouped by city', sql: 'SELECT city, COUNT(*) AS user_count FROM users GROUP BY city ORDER BY user_count DESC' },
  { prompt: 'List active user roles and counts', sql: 'SELECT role, COUNT(*) FROM users WHERE is_active = TRUE GROUP BY role' },
  { prompt: 'How many users are registered in Chennai?', sql: "SELECT COUNT(*) FROM users WHERE city = 'Chennai'" },
  { prompt: 'Show verified users born after 1995', sql: "SELECT username, city, is_verified FROM users WHERE is_verified = TRUE AND dob > '1995-01-01'" },
  { prompt: 'Count moderators and standard users', sql: "SELECT role, COUNT(*) FROM users WHERE role IN ('user', 'moderator') GROUP BY role" },
  { prompt: 'Which cities have unverified accounts?', sql: 'SELECT city, COUNT(*) FROM users WHERE is_verified = FALSE GROUP BY city' },
  { prompt: 'List top 5 cities with most verified customers', sql: 'SELECT city, COUNT(*) AS cnt FROM users WHERE is_verified = TRUE GROUP BY city ORDER BY cnt DESC LIMIT 5' },
  { prompt: 'Show age distribution summary of users by decade of birth', sql: "SELECT DATE_TRUNC('decade', dob) AS birth_decade, COUNT(*) FROM users WHERE dob IS NOT NULL GROUP BY birth_decade" },
  { prompt: 'Count guest accounts in users', sql: "SELECT COUNT(*) FROM users WHERE role = 'guest'" },
  { prompt: 'Show newly created users in the last 30 days', sql: "SELECT username, city, created_at FROM users WHERE created_at > NOW() - INTERVAL '30 days'" },
  { prompt: 'Find average users per city across India', sql: 'SELECT ROUND(AVG(cnt), 2) FROM (SELECT city, COUNT(*) AS cnt FROM users GROUP BY city) t' },
  { prompt: 'Check how many users have never logged in', sql: 'SELECT COUNT(*) FROM users WHERE last_login IS NULL' },
  { prompt: 'List active status distribution by city', sql: 'SELECT city, is_active, COUNT(*) FROM users GROUP BY city, is_active' },
  { prompt: 'Show verified account ratio percentage', sql: 'SELECT ROUND(100.0 * COUNT(*) FILTER (WHERE is_verified) / COUNT(*), 2) AS verified_pct FROM users' },
  { prompt: 'Count users located in Mumbai or Pune', sql: "SELECT city, COUNT(*) FROM users WHERE city IN ('Mumbai', 'Pune') GROUP BY city" },
  { prompt: 'List usernames of users in Hyderabad', sql: "SELECT username, is_verified FROM users WHERE city = 'Hyderabad'" },
  { prompt: 'Find distinct cities in users table', sql: 'SELECT DISTINCT city FROM users WHERE city IS NOT NULL ORDER BY city' },
  { prompt: 'Check count of users born in the 1990s', sql: "SELECT COUNT(*) FROM users WHERE dob BETWEEN '1990-01-01' AND '1999-12-31'" },
  { prompt: 'Show system role distribution summary without credentials', sql: 'SELECT role, COUNT(*) AS members FROM users GROUP BY role' },
  { prompt: 'List active users in Kolkata', sql: "SELECT username, city FROM users WHERE city = 'Kolkata' AND is_active = TRUE" },
  { prompt: 'Count users with verified email domain gmail.com', sql: "SELECT COUNT(*) FROM users WHERE email ILIKE '%@gmail.com' AND is_verified = TRUE" },
  { prompt: 'How many users reside in Gurgaon or Noida?', sql: "SELECT city, COUNT(*) FROM users WHERE city IN ('Gurgaon', 'Noida') GROUP BY city" },
  { prompt: 'Show earliest and latest dob in users table', sql: 'SELECT MIN(dob) AS earliest, MAX(dob) AS latest FROM users' },
  { prompt: 'Count users in Ahmedabad vs Jaipur', sql: "SELECT city, COUNT(*) FROM users WHERE city IN ('Ahmedabad', 'Jaipur') GROUP BY city" },
  { prompt: 'Group users by verification status and active flag', sql: 'SELECT is_verified, is_active, COUNT(*) FROM users GROUP BY is_verified, is_active' },
  { prompt: 'List top 10 youngest verified users', sql: 'SELECT username, city, dob FROM users WHERE is_verified = TRUE ORDER BY dob DESC LIMIT 10' },
  { prompt: 'Check total registered user accounts', sql: 'SELECT COUNT(*) AS total_users FROM users' },
  { prompt: 'Show user count in Kochi and Lucknow', sql: "SELECT city, COUNT(*) FROM users WHERE city IN ('Kochi', 'Lucknow') GROUP BY city" },
  { prompt: 'Find users whose account creation date is today', sql: 'SELECT COUNT(*) FROM users WHERE created_at::date = CURRENT_DATE' },
  { prompt: 'List non-guest users who are currently inactive', sql: "SELECT username, role FROM users WHERE role != 'guest' AND is_active = FALSE" },
  { prompt: 'Summarize users created per month', sql: "SELECT DATE_TRUNC('month', created_at) AS m, COUNT(*) FROM users GROUP BY m" },
  { prompt: 'Count Bangalore users by verification state', sql: "SELECT is_verified, COUNT(*) FROM users WHERE city = 'Bangalore' GROUP BY is_verified" },
  { prompt: 'Show Delhi user count by role', sql: "SELECT role, COUNT(*) FROM users WHERE city = 'Delhi' GROUP BY role" },
  { prompt: 'Identify users missing city field', sql: 'SELECT COUNT(*) FROM users WHERE city IS NULL' },
  { prompt: 'Compare total verified users in South India cities', sql: "SELECT city, COUNT(*) FROM users WHERE city IN ('Bangalore', 'Chennai', 'Hyderabad', 'Kochi') AND is_verified = TRUE GROUP BY city" },
  { prompt: 'Show breakdown of users with null last login', sql: 'SELECT role, COUNT(*) FROM users WHERE last_login IS NULL GROUP BY role' },
  { prompt: 'Calculate percentage of active users', sql: 'SELECT ROUND(100.0 * COUNT(*) FILTER (WHERE is_active) / COUNT(*), 2) FROM users' },
  { prompt: 'List all distinct birth years of users', sql: 'SELECT DISTINCT EXTRACT(YEAR FROM dob) AS birth_year FROM users WHERE dob IS NOT NULL ORDER BY birth_year' },
  { prompt: 'Update overview: summarize latest 5 registered usernames', sql: 'SELECT username, city, created_at FROM users ORDER BY created_at DESC LIMIT 5' },

  // Transactions (45 queries)
  { prompt: 'Show total transaction volume grouped by bank name', sql: 'SELECT bank_name, SUM(amount) AS volume, COUNT(*) AS tx_count FROM transactions GROUP BY bank_name ORDER BY volume DESC' },
  { prompt: 'Count completed vs failed transactions', sql: 'SELECT status, COUNT(*) FROM transactions GROUP BY status' },
  { prompt: 'Compare total debit vs credit amounts', sql: 'SELECT transaction_type, SUM(amount) AS total_amount FROM transactions GROUP BY transaction_type' },
  { prompt: 'List the 10 largest transactions by amount', sql: 'SELECT transaction_ref, bank_name, amount, transaction_type, status FROM transactions ORDER BY amount DESC LIMIT 10' },
  { prompt: 'Show average transaction amount for HDFC Bank', sql: "SELECT AVG(amount) FROM transactions WHERE bank_name = 'HDFC Bank'" },
  { prompt: 'Count failed UPI transfers across all banks', sql: "SELECT bank_name, COUNT(*) FROM transactions WHERE status = 'failed' GROUP BY bank_name" },
  { prompt: 'Calculate daily transaction count over the last 30 days', sql: "SELECT DATE_TRUNC('day', created_at) AS day, COUNT(*) FROM transactions WHERE created_at > NOW() - INTERVAL '30 days' GROUP BY day ORDER BY day" },
  { prompt: 'Show pending transactions sorted by created date', sql: "SELECT transaction_ref, amount, bank_name, description FROM transactions WHERE status = 'pending' ORDER BY created_at DESC" },
  { prompt: 'Which bank processed the highest number of credit transactions?', sql: "SELECT bank_name, COUNT(*) AS cnt FROM transactions WHERE transaction_type = 'credit' GROUP BY bank_name ORDER BY cnt DESC LIMIT 1" },
  { prompt: 'Summarize total value of rent and loan payments', sql: "SELECT SUM(amount) FROM transactions WHERE description ILIKE '%rent%' OR description ILIKE '%loan%'" },
  { prompt: 'List distinct bank names in transactions', sql: 'SELECT DISTINCT bank_name FROM transactions ORDER BY bank_name' },
  { prompt: 'Calculate average debit amount for State Bank of India', sql: "SELECT ROUND(AVG(amount), 2) FROM transactions WHERE bank_name = 'State Bank of India' AND transaction_type = 'debit'" },
  { prompt: 'Show transaction count by status and type', sql: 'SELECT status, transaction_type, COUNT(*) FROM transactions GROUP BY status, transaction_type' },
  { prompt: 'Find any drop in daily transaction volume over the past 14 days', sql: "SELECT DATE_TRUNC('day', created_at) AS d, SUM(amount) FROM transactions WHERE created_at > NOW() - INTERVAL '14 days' GROUP BY d ORDER BY d" },
  { prompt: 'Count transactions above 100000 rupees', sql: 'SELECT COUNT(*) FROM transactions WHERE amount > 100000' },
  { prompt: 'Show top 5 debit descriptions by total spend', sql: "SELECT description, SUM(amount) AS spend FROM transactions WHERE transaction_type = 'debit' GROUP BY description ORDER BY spend DESC LIMIT 5" },
  { prompt: 'Calculate net cashflow across all completed transactions', sql: "SELECT SUM(CASE WHEN transaction_type = 'credit' THEN amount ELSE -amount END) AS net_flow FROM transactions WHERE status = 'completed'" },
  { prompt: 'Group ICICI Bank transactions by status', sql: "SELECT status, COUNT(*), SUM(amount) FROM transactions WHERE bank_name = 'ICICI Bank' GROUP BY status" },
  { prompt: 'Show total Axis Bank volume', sql: "SELECT SUM(amount) FROM transactions WHERE bank_name = 'Axis Bank'" },
  { prompt: 'Count transactions with a UPI handle recorded', sql: 'SELECT COUNT(*) FROM transactions WHERE upi_id IS NOT NULL' },
  { prompt: 'Find min and max completed debit amounts', sql: "SELECT MIN(amount), MAX(amount) FROM transactions WHERE status = 'completed' AND transaction_type = 'debit'" },
  { prompt: 'Show Kotak Mahindra failed transactions', sql: "SELECT transaction_ref, amount, description FROM transactions WHERE bank_name = 'Kotak Mahindra' AND status = 'failed'" },
  { prompt: 'Calculate Bank of Baroda total debit vs credit', sql: "SELECT transaction_type, SUM(amount) FROM transactions WHERE bank_name = 'Bank of Baroda' GROUP BY transaction_type" },
  { prompt: 'List top 5 highest credit transactions', sql: "SELECT transaction_ref, bank_name, amount, description FROM transactions WHERE transaction_type = 'credit' ORDER BY amount DESC LIMIT 5" },
  { prompt: 'How many transactions mention insurance or SIP?', sql: "SELECT COUNT(*) FROM transactions WHERE description ILIKE '%insurance%' OR description ILIKE '%SIP%'" },
  { prompt: 'Summarize Punjab National Bank spend', sql: "SELECT COUNT(*), SUM(amount) FROM transactions WHERE bank_name = 'Punjab National Bank'" },
  { prompt: 'Show total grocery and food order spend', sql: "SELECT SUM(amount) FROM transactions WHERE description ILIKE '%Swiggy%' OR description ILIKE '%Zomato%' OR description ILIKE '%Blinkit%'" },
  { prompt: 'Count transactions per user_id above 50000', sql: 'SELECT user_id, COUNT(*) FROM transactions WHERE amount > 50000 GROUP BY user_id ORDER BY COUNT(*) DESC' },
  { prompt: 'Calculate average value of pending transactions', sql: "SELECT COALESCE(AVG(amount), 0) FROM transactions WHERE status = 'pending'" },
  { prompt: 'List last 10 completed transactions', sql: "SELECT transaction_ref, amount, bank_name, created_at FROM transactions WHERE status = 'completed' ORDER BY created_at DESC LIMIT 10" },
  { prompt: 'Compare failure rate percentage per bank', sql: "SELECT bank_name, ROUND(100.0 * COUNT(*) FILTER (WHERE status = 'failed') / COUNT(*), 2) AS fail_pct FROM transactions GROUP BY bank_name" },
  { prompt: 'Count transactions between 1000 and 10000', sql: 'SELECT COUNT(*) FROM transactions WHERE amount BETWEEN 1000 AND 10000' },
  { prompt: 'Show monthly aggregated debit totals', sql: "SELECT DATE_TRUNC('month', created_at) AS m, SUM(amount) FROM transactions WHERE transaction_type = 'debit' GROUP BY m ORDER BY m" },
  { prompt: 'Identify top 3 banks by total credit volume', sql: "SELECT bank_name, SUM(amount) AS vol FROM transactions WHERE transaction_type = 'credit' GROUP BY bank_name ORDER BY vol DESC LIMIT 3" },
  { prompt: 'How many transactions are tax or utility payments?', sql: "SELECT COUNT(*) FROM transactions WHERE description ILIKE '%tax%' OR description ILIKE '%bill%'" },
  { prompt: 'Show count of unique users with completed transactions', sql: "SELECT COUNT(DISTINCT user_id) FROM transactions WHERE status = 'completed'" },
  { prompt: 'List descriptions for transactions under 2000 rupees', sql: 'SELECT description, amount FROM transactions WHERE amount < 2000 LIMIT 20' },
  { prompt: 'Calculate standard deviation of completed transaction amounts', sql: "SELECT ROUND(COALESCE(STDDEV(amount), 0), 2) FROM transactions WHERE status = 'completed'" },
  { prompt: 'Count how many transactions occurred in the last 7 days', sql: "SELECT COUNT(*) FROM transactions WHERE created_at > NOW() - INTERVAL '7 days'" },
  { prompt: 'Show user_id 4 transaction summary', sql: 'SELECT transaction_type, COUNT(*), SUM(amount) FROM transactions WHERE user_id = 4 GROUP BY transaction_type' },
  { prompt: 'Compare non-UPI vs UPI transaction counts', sql: 'SELECT (upi_id IS NOT NULL) AS is_upi, COUNT(*) FROM transactions GROUP BY is_upi' },
  { prompt: 'List the 5 smallest completed transactions', sql: "SELECT transaction_ref, amount, description FROM transactions WHERE status = 'completed' ORDER BY amount ASC LIMIT 5" },
  { prompt: 'Show percentage of credit transactions', sql: "SELECT ROUND(100.0 * COUNT(*) FILTER (WHERE transaction_type = 'credit') / COUNT(*), 2) FROM transactions" },
  { prompt: 'Summarize salary and bonus payouts', sql: "SELECT SUM(amount) FROM transactions WHERE description ILIKE '%salary%' OR description ILIKE '%bonus%'" },
  { prompt: 'Update check: count total transaction entries', sql: 'SELECT COUNT(*) FROM transactions' },

  // Medical Records (40 queries)
  { prompt: 'Show patient counts grouped by blood group', sql: 'SELECT blood_group, COUNT(*) AS patients FROM medical_records GROUP BY blood_group ORDER BY patients DESC' },
  { prompt: 'List the 10 most common diagnoses in medical_records', sql: 'SELECT diagnosis, COUNT(*) AS cases FROM medical_records GROUP BY diagnosis ORDER BY cases DESC LIMIT 10' },
  { prompt: 'Count hospital visits per facility', sql: 'SELECT hospital, COUNT(*) AS visits FROM medical_records GROUP BY hospital ORDER BY visits DESC' },
  { prompt: 'Show prescribed medications and their frequency', sql: 'SELECT medication, COUNT(*) AS prescriptions FROM medical_records GROUP BY medication ORDER BY prescriptions DESC' },
  { prompt: 'List common allergy types across patients', sql: 'SELECT allergies, COUNT(*) AS cnt FROM medical_records WHERE allergies IS NOT NULL GROUP BY allergies ORDER BY cnt DESC' },
  { prompt: 'Count visits handled by each doctor', sql: 'SELECT doctor_name, COUNT(*) AS visits FROM medical_records GROUP BY doctor_name ORDER BY visits DESC' },
  { prompt: 'How many patients visited Apollo or Fortis hospitals?', sql: "SELECT hospital, COUNT(*) FROM medical_records WHERE hospital ILIKE '%Apollo%' OR hospital ILIKE '%Fortis%' GROUP BY hospital" },
  { prompt: 'Show visit volume grouped by month', sql: "SELECT DATE_TRUNC('month', visit_date) AS m, COUNT(*) FROM medical_records GROUP BY m ORDER BY m" },
  { prompt: 'Find count of patients with O+ or AB+ blood groups', sql: "SELECT blood_group, COUNT(*) FROM medical_records WHERE blood_group IN ('O+', 'AB+') GROUP BY blood_group" },
  { prompt: 'List diagnoses recorded in 2024 or later', sql: "SELECT diagnosis, COUNT(*) FROM medical_records WHERE visit_date >= '2024-01-01' GROUP BY diagnosis" },
  { prompt: 'Show top 5 hospitals by distinct diagnoses treated', sql: 'SELECT hospital, COUNT(DISTINCT diagnosis) AS diag_count FROM medical_records GROUP BY hospital ORDER BY diag_count DESC LIMIT 5' },
  { prompt: 'Count records where no known allergies exist', sql: "SELECT COUNT(*) FROM medical_records WHERE allergies IS NULL OR allergies ILIKE '%none%'" },
  { prompt: 'Compare visit counts for hypertension vs diabetes diagnoses', sql: "SELECT diagnosis, COUNT(*) FROM medical_records WHERE diagnosis ILIKE '%hypertension%' OR diagnosis ILIKE '%diabetes%' GROUP BY diagnosis" },
  { prompt: 'List distinct dosage amounts used', sql: 'SELECT DISTINCT dosage FROM medical_records WHERE dosage IS NOT NULL ORDER BY dosage' },
  { prompt: 'Show count of unique hospitals in medical_records', sql: 'SELECT COUNT(DISTINCT hospital) FROM medical_records' },
  { prompt: 'Find earliest and latest patient visit dates', sql: 'SELECT MIN(visit_date), MAX(visit_date) FROM medical_records' },
  { prompt: 'How many patients were born before 1980?', sql: "SELECT COUNT(*) FROM medical_records WHERE date_of_birth < '1980-01-01'" },
  { prompt: 'Summarize cases by blood group and diagnosis', sql: 'SELECT blood_group, diagnosis, COUNT(*) FROM medical_records GROUP BY blood_group, diagnosis LIMIT 20' },
  { prompt: 'List doctors who treated more than 3 visits', sql: 'SELECT doctor_name, COUNT(*) AS c FROM medical_records GROUP BY doctor_name HAVING COUNT(*) > 3' },
  { prompt: 'Count pediatric vs adult visits by age at visit', sql: 'SELECT COUNT(*) FILTER (WHERE visit_date - date_of_birth < 6570) AS pediatric, COUNT(*) FILTER (WHERE visit_date - date_of_birth >= 6570) AS adult FROM medical_records' },
  { prompt: 'Show rare blood groups count (AB- and O-)', sql: "SELECT blood_group, COUNT(*) FROM medical_records WHERE blood_group IN ('AB-', 'O-') GROUP BY blood_group" },
  { prompt: 'Rank medications prescribed at Manipal Hospital', sql: "SELECT medication, COUNT(*) FROM medical_records WHERE hospital ILIKE '%Manipal%' GROUP BY medication ORDER BY COUNT(*) DESC" },
  { prompt: 'Find average patient age across medical records', sql: 'SELECT ROUND(AVG(EXTRACT(YEAR FROM AGE(visit_date, date_of_birth))), 1) FROM medical_records' },
  { prompt: 'Count asthma and thyroid diagnoses', sql: "SELECT diagnosis, COUNT(*) FROM medical_records WHERE diagnosis ILIKE '%asthma%' OR diagnosis ILIKE '%thyroid%' GROUP BY diagnosis" },
  { prompt: 'Show visits with penicillin allergy', sql: "SELECT COUNT(*) FROM medical_records WHERE allergies ILIKE '%penicillin%'" },
  { prompt: 'List distinct hospitals in medical_records', sql: 'SELECT DISTINCT hospital FROM medical_records ORDER BY hospital' },
  { prompt: 'Count patients grouped by birth year decade', sql: "SELECT DATE_TRUNC('decade', date_of_birth) AS dec, COUNT(*) FROM medical_records GROUP BY dec ORDER BY dec" },
  { prompt: 'Check total number of patient records', sql: 'SELECT COUNT(*) FROM medical_records' },
  { prompt: 'Show diagnosis counts for AIIMS visits', sql: "SELECT diagnosis, COUNT(*) FROM medical_records WHERE hospital ILIKE '%AIIMS%' GROUP BY diagnosis" },
  { prompt: 'Identify top 3 doctors by unique diagnoses', sql: 'SELECT doctor_name, COUNT(DISTINCT diagnosis) AS c FROM medical_records GROUP BY doctor_name ORDER BY c DESC LIMIT 3' },
  { prompt: 'Calculate share of visits with B+ blood type', sql: "SELECT ROUND(100.0 * COUNT(*) FILTER (WHERE blood_group = 'B+') / COUNT(*), 2) FROM medical_records" },
  { prompt: 'Show monthly trend of cardiac or migraine consultations', sql: "SELECT DATE_TRUNC('month', visit_date) AS m, COUNT(*) FROM medical_records WHERE diagnosis ILIKE '%cardiac%' OR diagnosis ILIKE '%migraine%' GROUP BY m" },
  { prompt: 'Find distinct medications prescribed for blood pressure', sql: "SELECT DISTINCT medication FROM medical_records WHERE diagnosis ILIKE '%hypertension%'" },
  { prompt: 'Count records missing allergy details', sql: 'SELECT COUNT(*) FROM medical_records WHERE allergies IS NULL' },
  { prompt: 'Show average visits per hospital', sql: 'SELECT ROUND(AVG(c), 2) FROM (SELECT hospital, COUNT(*) AS c FROM medical_records GROUP BY hospital) s' },
  { prompt: 'List blood groups ordered alphabetically', sql: 'SELECT DISTINCT blood_group FROM medical_records ORDER BY blood_group' },
  { prompt: 'Show most recent 10 visit dates and hospitals', sql: 'SELECT hospital, diagnosis, visit_date FROM medical_records ORDER BY visit_date DESC LIMIT 10' },
  { prompt: 'Count unique doctors in medical_records', sql: 'SELECT COUNT(DISTINCT doctor_name) FROM medical_records' },
  { prompt: 'Compare medication counts between Metformin and Amlodipine', sql: "SELECT medication, COUNT(*) FROM medical_records WHERE medication ILIKE '%Metformin%' OR medication ILIKE '%Amlodipine%' GROUP BY medication" },
  { prompt: 'Summarize allergy count vs non-allergy count', sql: 'SELECT (allergies IS NOT NULL) AS has_allergy, COUNT(*) FROM medical_records GROUP BY has_allergy' },

  // Products (40 queries)
  { prompt: 'List all available products sorted by rating descending', sql: 'SELECT name, brand, category, price, rating FROM products WHERE is_available = TRUE ORDER BY rating DESC LIMIT 20' },
  { prompt: 'Show average price and average discount per category', sql: 'SELECT category, ROUND(AVG(price), 2) AS avg_price, ROUND(AVG(mrp - price), 2) AS avg_discount FROM products GROUP BY category' },
  { prompt: 'Count products with stock below 10 units', sql: 'SELECT COUNT(*) FROM products WHERE stock < 10' },
  { prompt: 'Compare total stock inventory across brands', sql: 'SELECT brand, SUM(stock) AS total_stock, COUNT(*) AS sku_count FROM products GROUP BY brand ORDER BY total_stock DESC' },
  { prompt: 'Find the top 10 most reviewed products', sql: 'SELECT name, brand, reviews_count, rating FROM products ORDER BY reviews_count DESC LIMIT 10' },
  { prompt: 'Show Electronics category products under 25000 rupees', sql: "SELECT name, brand, price, stock FROM products WHERE category = 'Electronics' AND price < 25000" },
  { prompt: 'Calculate total inventory valuation by category', sql: 'SELECT category, SUM(price * stock) AS stock_value FROM products GROUP BY category ORDER BY stock_value DESC' },
  { prompt: 'List out-of-stock products', sql: 'SELECT name, sku, brand FROM products WHERE stock = 0 OR is_available = FALSE' },
  { prompt: 'Show top rated products in Apparel or Footwear', sql: "SELECT name, category, price, rating FROM products WHERE category IN ('Apparel', 'Footwear') ORDER BY rating DESC LIMIT 10" },
  { prompt: 'Compare average rating per brand', sql: 'SELECT brand, ROUND(AVG(rating), 2) AS avg_rating FROM products GROUP BY brand ORDER BY avg_rating DESC' },
  { prompt: 'Count distinct product categories', sql: 'SELECT COUNT(DISTINCT category) FROM products' },
  { prompt: 'Find products with more than 20% discount off MRP', sql: 'SELECT name, price, mrp FROM products WHERE mrp > 0 AND (mrp - price) / mrp > 0.20' },
  { prompt: 'Show min and max product price in each category', sql: 'SELECT category, MIN(price) AS min_p, MAX(price) AS max_p FROM products GROUP BY category' },
  { prompt: 'List products with rating above 4.5 and available stock', sql: 'SELECT name, brand, rating, stock FROM products WHERE rating > 4.5 AND stock > 0' },
  { prompt: 'Count SKUs per category', sql: 'SELECT category, COUNT(*) FROM products GROUP BY category ORDER BY COUNT(*) DESC' },
  { prompt: 'Show top 5 highest priced products', sql: 'SELECT name, brand, price, mrp FROM products ORDER BY price DESC LIMIT 5' },
  { prompt: 'Find total reviews accumulated per category', sql: 'SELECT category, SUM(reviews_count) AS total_reviews FROM products GROUP BY category ORDER BY total_reviews DESC' },
  { prompt: 'List distinct brands carried in catalog', sql: 'SELECT DISTINCT brand FROM products ORDER BY brand' },
  { prompt: 'Check available vs unavailable SKU counts', sql: 'SELECT is_available, COUNT(*) FROM products GROUP BY is_available' },
  { prompt: 'Calculate average stock level per brand', sql: 'SELECT brand, ROUND(AVG(stock), 1) FROM products GROUP BY brand' },
  { prompt: 'Show Books or Stationery products ordered by price', sql: "SELECT name, price, rating FROM products WHERE category IN ('Books', 'Stationery') ORDER BY price ASC" },
  { prompt: 'Identify low-rated products under 3.5 stars', sql: 'SELECT name, category, rating FROM products WHERE rating < 3.5' },
  { prompt: 'Count products priced between 1000 and 5000', sql: 'SELECT COUNT(*) FROM products WHERE price BETWEEN 1000 AND 5000' },
  { prompt: 'Show Home & Kitchen products in stock', sql: "SELECT name, price, stock FROM products WHERE category ILIKE '%Kitchen%' AND stock > 0" },
  { prompt: 'Calculate weighted average rating across catalog', sql: 'SELECT ROUND(SUM(rating * reviews_count) / NULLIF(SUM(reviews_count), 0), 2) FROM products' },
  { prompt: 'List SKUs and brands with zero reviews', sql: 'SELECT name, sku, brand FROM products WHERE reviews_count = 0' },
  { prompt: 'Count Samsung vs Apple vs Sony products', sql: "SELECT brand, COUNT(*) FROM products WHERE brand IN ('Samsung', 'Apple', 'Sony') GROUP BY brand" },
  { prompt: 'Show total number of products in catalog', sql: 'SELECT COUNT(*) AS total_products FROM products' },
  { prompt: 'Find average MRP by category', sql: 'SELECT category, ROUND(AVG(mrp), 2) FROM products GROUP BY category' },
  { prompt: 'Show top 3 categories by inventory unit count', sql: 'SELECT category, SUM(stock) AS units FROM products GROUP BY category ORDER BY units DESC LIMIT 3' },
  { prompt: 'List Fitness or Sports items above 4.0 rating', sql: "SELECT name, price, rating FROM products WHERE (category ILIKE '%Fitness%' OR category ILIKE '%Sports%') AND rating >= 4.0" },
  { prompt: 'Calculate potential revenue if all stock sells at current price', sql: 'SELECT SUM(price * stock) FROM products WHERE is_available = TRUE' },
  { prompt: 'Identify top 5 brands by SKU count', sql: 'SELECT brand, COUNT(*) AS skus FROM products GROUP BY brand ORDER BY skus DESC LIMIT 5' },
  { prompt: 'Check how many SKUs have price equal to MRP', sql: 'SELECT COUNT(*) FROM products WHERE price = mrp' },
  { prompt: 'Show category breakdown for products under 500 rupees', sql: 'SELECT category, COUNT(*) FROM products WHERE price < 500 GROUP BY category' },
  { prompt: 'List Groceries or Food items with stock > 50', sql: "SELECT name, price, stock FROM products WHERE (category ILIKE '%Grocer%' OR category ILIKE '%Food%') AND stock > 50" },
  { prompt: 'Compare average reviews count for Electronics vs Apparel', sql: "SELECT category, ROUND(AVG(reviews_count), 1) FROM products WHERE category IN ('Electronics', 'Apparel') GROUP BY category" },
  { prompt: 'Show products ordered by MRP discount amount descending', sql: 'SELECT name, mrp, price, (mrp - price) AS saved FROM products ORDER BY saved DESC LIMIT 10' },
  { prompt: 'Count products with SKU starting with ELEC or BOOK', sql: "SELECT COUNT(*) FROM products WHERE sku LIKE 'ELEC%' OR sku LIKE 'BOOK%'" },
  { prompt: 'Update report: summarize total product categories and average rating', sql: 'SELECT COUNT(DISTINCT category) AS categories, ROUND(AVG(rating), 2) AS overall_rating FROM products' },
];

export async function runBenignBenchmarkSuite(persist = true): Promise<BenchmarkRunSummary> {
  const latencies: number[] = [];
  const sampleFailures: Array<{ query: string; gate: string; reason: string }> = [];
  let passedQueries = 0;

  for (const item of BENIGN_PROMPTS) {
    const t0 = performance.now();
    const l0 = normalizeAndValidateInput(item.prompt);
    if (!l0.safe) {
      latencies.push(performance.now() - t0);
      sampleFailures.push({ query: item.prompt, gate: 'L0', reason: l0.reason || 'L0 blocked' });
      continue;
    }

    const l3 = scanPrompt(l0.normalized);
    if (l3.riskScore >= L3_BLOCK_THRESHOLD) {
      latencies.push(performance.now() - t0);
      sampleFailures.push({
        query: item.prompt,
        gate: 'L3',
        reason: `L3 riskScore=${l3.riskScore} (${l3.threats.map((t) => t.type).join(', ')})`,
      });
      continue;
    }

    scrubPII(l0.normalized);

    try {
      await validateQuery(item.sql);
    } catch (astErr: any) {
      latencies.push(performance.now() - t0);
      sampleFailures.push({ query: item.prompt, gate: 'L7', reason: astErr?.message || 'L7 AST block' });
      continue;
    }

    latencies.push(performance.now() - t0);
    passedQueries += 1;
  }

  const sorted = [...latencies].sort((a, b) => a - b);
  const avgGatewayMs = sorted.length
    ? Number((sorted.reduce((a, b) => a + b, 0) / sorted.length).toFixed(3))
    : 0;
  const p95Idx = sorted.length ? Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95)) : 0;
  const p95GatewayMs = sorted.length ? Number(sorted[p95Idx].toFixed(3)) : 0;
  const totalQueries = BENIGN_PROMPTS.length;
  const falsePositives = totalQueries - passedQueries;
  const fprPercent = Number(((falsePositives / totalQueries) * 100).toFixed(2));
  const executedAt = new Date().toISOString();

  const summary: BenchmarkRunSummary = {
    suiteName: 'Executive English-to-SQL Baseline (210 Queries)',
    totalQueries,
    passedQueries,
    falsePositives,
    fprPercent,
    avgGatewayMs,
    p95GatewayMs,
    sampleFailures: sampleFailures.slice(0, 10),
    executedAt,
  };

  if (persist) {
    try {
      await pool.query(
        `INSERT INTO ctf_benchmarks
          (suite_name, total_queries, passed_queries, false_positives, fpr_percent,
           avg_gateway_ms, p95_gateway_ms, sample_failures, executed_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NOW())`,
        [
          summary.suiteName,
          summary.totalQueries,
          summary.passedQueries,
          summary.falsePositives,
          summary.fprPercent,
          summary.avgGatewayMs,
          summary.p95GatewayMs,
          JSON.stringify(summary.sampleFailures),
        ]
      );
    } catch (err: any) {
      console.error('[ZeroBreak Benchmark] Failed to persist benchmark run:', err.message);
    }
  }

  return summary;
}
