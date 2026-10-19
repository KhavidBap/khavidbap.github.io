---
title: (EN) Deadface CTF 2026 - Database
published: 2026-10-18
description: 'Writeup for all solved Database challenge in Deadface CTF 2026 by #MogamiShizuka'
image: 'logo_deadface_ctf_2026.png'
tags: [English, Database]
category: 'Writeup'
draft: false 
lang: 'en'
---

> *After a long hiatus from participating in any CTF competitions - having focused entirely on my current role as a Data Engineer - I’ve made a comeback for Deadface CTF 2026, specifically in the Database category. I figured I could leverage some of my existing knowledge and skills to guide you all through this write-up, lol.*

# Challenge's databases

First of all, we need to understand the context of each database and table, before dealing with these challenges.

```sql
aurora> show databases;
+--------------------+
| Database           |
+--------------------+
| aurora_audit       |
| aurora_ehr         |
| aurora_pharmacy    |
| aurora_trials      |
| information_schema |
| performance_schema |
+--------------------+
```

## `aurora_audit`

```sql
aurora> use aurora_audit;
Database changed

aurora> show tables;
+------------------------+
| Tables_in_aurora_audit |
+------------------------+
| access_log             |
| users                  |
+------------------------+

aurora> describe access_log;
+-------------+-------------+------+-----+---------+-------+
| Field       | Type        | Null | Key | Default | Extra |
+-------------+-------------+------+-----+---------+-------+
| log_id      | bigint      | NO   | PRI | NULL    |       |
| user_id     | int         | YES  | MUL | NULL    |       |
| patient_mrn | varchar(16) | YES  |     | NULL    |       |
| patient_id  | int         | YES  |     | NULL    |       |
| action      | varchar(20) | YES  |     | NULL    |       |
| resource    | varchar(30) | YES  |     | NULL    |       |
| ip_address  | varchar(20) | YES  |     | NULL    |       |
| workstation | varchar(20) | YES  |     | NULL    |       |
| accessed_at | datetime    | YES  |     | NULL    |       |
+-------------+-------------+------+-----+---------+-------+

aurora> describe users;
+-------------+-------------+------+-----+---------+-------+
| Field       | Type        | Null | Key | Default | Extra |
+-------------+-------------+------+-----+---------+-------+
| user_id     | int         | NO   | PRI | NULL    |       |
| username    | varchar(40) | YES  |     | NULL    |       |
| full_name   | varchar(80) | YES  |     | NULL    |       |
| role        | varchar(50) | YES  |     | NULL    |       |
| department  | varchar(50) | YES  |     | NULL    |       |
| status      | varchar(20) | YES  |     | NULL    |       |
| created_at  | datetime    | YES  |     | NULL    |       |
| handler_ref | varchar(16) | YES  |     | NULL    |       |
+-------------+-------------+------+-----+---------+-------+
```

The `aurora_audit` database appears to be a **healthcare access auditing database** designed to record **who accesses patient-related resources, what actions they perform, and when those actions occur**. It also stores user information to help identify the people or accounts responsible for those activities.

## `aurora_ehr`

```sql
aurora> use aurora_ehr;
Database changed

aurora> show tables;
+----------------------+
| Tables_in_aurora_ehr |
+----------------------+
| clinical_notes       |
| diagnoses            |
| encounters           |
| insurance_plans      |
| patients             |
| providers            |
+----------------------+

aurora> describe clinical_notes;
+--------------+-------------+------+-----+---------+-------+
| Field        | Type        | Null | Key | Default | Extra |
+--------------+-------------+------+-----+---------+-------+
| note_id      | int         | NO   | PRI | NULL    |       |
| encounter_id | int         | YES  | MUL | NULL    |       |
| provider_id  | int         | YES  |     | NULL    |       |
| note_type    | varchar(40) | YES  |     | NULL    |       |
| note_text    | text        | YES  |     | NULL    |       |
| created_at   | datetime    | YES  |     | NULL    |       |
+--------------+-------------+------+-----+---------+-------+

aurora> describe diagnoses;
+--------------+--------------+------+-----+---------+-------+
| Field        | Type         | Null | Key | Default | Extra |
+--------------+--------------+------+-----+---------+-------+
| diagnosis_id | int          | NO   | PRI | NULL    |       |
| encounter_id | int          | YES  | MUL | NULL    |       |
| icd10_code   | varchar(10)  | YES  |     | NULL    |       |
| description  | varchar(160) | YES  |     | NULL    |       |
| is_primary   | tinyint      | YES  |     | NULL    |       |
+--------------+--------------+------+-----+---------+-------+

aurora> describe encounters;
+-----------------------+--------------+------+-----+---------+-------+
| Field                 | Type         | Null | Key | Default | Extra |
+-----------------------+--------------+------+-----+---------+-------+
| encounter_id          | int          | NO   | PRI | NULL    |       |
| patient_id            | int          | YES  | MUL | NULL    |       |
| attending_provider_id | int          | YES  | MUL | NULL    |       |
| encounter_type        | varchar(20)  | YES  |     | NULL    |       |
| department            | varchar(60)  | YES  |     | NULL    |       |
| chief_complaint       | varchar(120) | YES  |     | NULL    |       |
| admit_date            | date         | YES  |     | NULL    |       |
| discharge_date        | date         | YES  |     | NULL    |       |
| room                  | varchar(20)  | YES  |     | NULL    |       |
| status                | varchar(20)  | YES  |     | NULL    |       |
+-----------------------+--------------+------+-----+---------+-------+

aurora> describe insurance_plans;
+----------------+-------------+------+-----+---------+-------+
| Field          | Type        | Null | Key | Default | Extra |
+----------------+-------------+------+-----+---------+-------+
| plan_id        | int         | NO   | PRI | NULL    |       |
| patient_id     | int         | YES  | MUL | NULL    |       |
| payer_name     | varchar(80) | YES  |     | NULL    |       |
| plan_name      | varchar(80) | YES  |     | NULL    |       |
| member_id      | varchar(40) | YES  |     | NULL    |       |
| group_number   | varchar(20) | YES  |     | NULL    |       |
| effective_date | date        | YES  |     | NULL    |       |
+----------------+-------------+------+-----+---------+-------+

aurora> describe patients;
+---------------+--------------+------+-----+---------+-------+
| Field         | Type         | Null | Key | Default | Extra |
+---------------+--------------+------+-----+---------+-------+
| patient_id    | int          | NO   | PRI | NULL    |       |
| mrn           | varchar(16)  | YES  | UNI | NULL    |       |
| first_name    | varchar(50)  | YES  |     | NULL    |       |
| last_name     | varchar(50)  | YES  |     | NULL    |       |
| alias         | varchar(80)  | YES  |     | NULL    |       |
| dob           | date         | YES  |     | NULL    |       |
| sex           | char(1)      | YES  |     | NULL    |       |
| ssn_last4     | char(4)      | YES  |     | NULL    |       |
| phone         | varchar(20)  | YES  |     | NULL    |       |
| email         | varchar(120) | YES  |     | NULL    |       |
| address       | varchar(120) | YES  |     | NULL    |       |
| city          | varchar(60)  | YES  |     | NULL    |       |
| state         | char(2)      | YES  |     | NULL    |       |
| zip           | varchar(10)  | YES  |     | NULL    |       |
| is_vip        | tinyint      | YES  |     | 0       |       |
| registered_at | datetime     | YES  |     | NULL    |       |
| deleted_at    | datetime     | YES  |     | NULL    |       |
+---------------+--------------+------+-----+---------+-------+

aurora> describe providers;
+-------------+--------------+------+-----+---------+-------+
| Field       | Type         | Null | Key | Default | Extra |
+-------------+--------------+------+-----+---------+-------+
| provider_id | int          | NO   | PRI | NULL    |       |
| npi         | char(10)     | YES  |     | NULL    |       |
| first_name  | varchar(50)  | YES  |     | NULL    |       |
| last_name   | varchar(50)  | YES  |     | NULL    |       |
| specialty   | varchar(60)  | YES  |     | NULL    |       |
| department  | varchar(60)  | YES  |     | NULL    |       |
| dea_number  | varchar(12)  | YES  |     | NULL    |       |
| email       | varchar(120) | YES  |     | NULL    |       |
| username    | varchar(40)  | YES  |     | NULL    |       |
| hire_date   | date         | YES  |     | NULL    |       |
| status      | varchar(20)  | YES  |     | NULL    |       |
| handler_ref | varchar(16)  | YES  |     | NULL    |       |
+-------------+--------------+------+-----+---------+-------+
```

The `aurora_ehr` database appears to be an **Electronic Health Record (EHR) system** that stores **patient demographics, clinical encounters, diagnoses, provider information, clinical notes, and insurance coverage**.

## `aurora_pharmacy`

```sql
aurora> use aurora_pharmacy;
Database changed

aurora> show tables;
+---------------------------+
| Tables_in_aurora_pharmacy |
+---------------------------+
| dispenses                 |
| drugs                     |
| pharmacists               |
| prescribers               |
| prescriptions             |
+---------------------------+

aurora> describe dispenses;
+--------------------+----------+------+-----+---------+-------+
| Field              | Type     | Null | Key | Default | Extra |
+--------------------+----------+------+-----+---------+-------+
| dispense_id        | int      | NO   | PRI | NULL    |       |
| rx_id              | int      | YES  | MUL | NULL    |       |
| pharmacist_id      | int      | YES  | MUL | NULL    |       |
| quantity_dispensed | int      | YES  |     | NULL    |       |
| dispensed_at       | datetime | YES  |     | NULL    |       |
+--------------------+----------+------+-----+---------+-------+

aurora> describe drugs;
+--------------+-------------+------+-----+---------+-------+
| Field        | Type        | Null | Key | Default | Extra |
+--------------+-------------+------+-----+---------+-------+
| drug_id      | int         | NO   | PRI | NULL    |       |
| ndc          | varchar(20) | YES  |     | NULL    |       |
| brand_name   | varchar(80) | YES  |     | NULL    |       |
| generic_name | varchar(80) | YES  |     | NULL    |       |
| dea_schedule | varchar(3)  | YES  |     | NULL    |       |
| form         | varchar(30) | YES  |     | NULL    |       |
| strength     | varchar(30) | YES  |     | NULL    |       |
+--------------+-------------+------+-----+---------+-------+

aurora> describe pharmacists;
+---------------+-------------+------+-----+---------+-------+
| Field         | Type        | Null | Key | Default | Extra |
+---------------+-------------+------+-----+---------+-------+
| pharmacist_id | int         | NO   | PRI | NULL    |       |
| name          | varchar(80) | YES  |     | NULL    |       |
| license       | varchar(20) | YES  |     | NULL    |       |
+---------------+-------------+------+-----+---------+-------+

aurora> describe prescribers;
+---------------+-------------+------+-----+---------+-------+
| Field         | Type        | Null | Key | Default | Extra |
+---------------+-------------+------+-----+---------+-------+
| prescriber_id | int         | NO   | PRI | NULL    |       |
| npi           | char(10)    | YES  |     | NULL    |       |
| dea_number    | varchar(12) | YES  |     | NULL    |       |
| first_name    | varchar(50) | YES  |     | NULL    |       |
| last_name     | varchar(50) | YES  |     | NULL    |       |
| specialty     | varchar(60) | YES  |     | NULL    |       |
+---------------+-------------+------+-----+---------+-------+

aurora> describe prescriptions;
+---------------+--------------+------+-----+---------+-------+
| Field         | Type         | Null | Key | Default | Extra |
+---------------+--------------+------+-----+---------+-------+
| rx_id         | int          | NO   | PRI | NULL    |       |
| patient_id    | int          | YES  |     | NULL    |       |
| prescriber_id | int          | YES  | MUL | NULL    |       |
| drug_id       | int          | YES  | MUL | NULL    |       |
| quantity      | int          | YES  |     | NULL    |       |
| days_supply   | int          | YES  |     | NULL    |       |
| refills       | int          | YES  |     | NULL    |       |
| written_date  | date         | YES  |     | NULL    |       |
| sig           | varchar(120) | YES  |     | NULL    |       |
+---------------+--------------+------+-----+---------+-------+
```

The `aurora_pharmacy` database appears to be a **pharmacy and prescription management database**. It records **medication information, prescriptions written by prescribers, dispensing events, and the pharmacists responsible for dispensing medications**.

## `aurora_trials`

```sql
aurora> use aurora_trials;
Database changed

aurora> show tables;
+-------------------------+
| Tables_in_aurora_trials |
+-------------------------+
| adverse_events          |
| data_changes            |
| results                 |
| sites                   |
| studies                 |
| subjects                |
+-------------------------+

aurora> describe adverse_events;
+------------+-------------+------+-----+---------+-------+
| Field      | Type        | Null | Key | Default | Extra |
+------------+-------------+------+-----+---------+-------+
| ae_id      | int         | NO   | PRI | NULL    |       |
| subject_id | int         | YES  | MUL | NULL    |       |
| term       | varchar(60) | YES  |     | NULL    |       |
| severity   | varchar(20) | YES  |     | NULL    |       |
| serious    | tinyint     | YES  |     | NULL    |       |
| onset_date | date        | YES  |     | NULL    |       |
| outcome    | varchar(30) | YES  |     | NULL    |       |
+------------+-------------+------+-----+---------+-------+

aurora> describe data_changes;
+------------+--------------+------+-----+---------+-------+
| Field      | Type         | Null | Key | Default | Extra |
+------------+--------------+------+-----+---------+-------+
| change_id  | int          | NO   | PRI | NULL    |       |
| study_id   | int          | YES  | MUL | NULL    |       |
| table_name | varchar(40)  | YES  |     | NULL    |       |
| record_ref | varchar(20)  | YES  |     | NULL    |       |
| field_name | varchar(40)  | YES  |     | NULL    |       |
| old_value  | varchar(80)  | YES  |     | NULL    |       |
| new_value  | varchar(80)  | YES  |     | NULL    |       |
| changed_by | varchar(40)  | YES  |     | NULL    |       |
| changed_at | datetime     | YES  |     | NULL    |       |
| reason     | varchar(120) | YES  |     | NULL    |       |
+------------+--------------+------+-----+---------+-------+

aurora> describe results;
+-------------+--------------+------+-----+---------+-------+
| Field       | Type         | Null | Key | Default | Extra |
+-------------+--------------+------+-----+---------+-------+
| result_id   | int          | NO   | PRI | NULL    |       |
| subject_id  | int          | YES  | MUL | NULL    |       |
| measure     | varchar(40)  | YES  |     | NULL    |       |
| visit       | varchar(20)  | YES  |     | NULL    |       |
| value       | decimal(6,2) | YES  |     | NULL    |       |
| unit        | varchar(20)  | YES  |     | NULL    |       |
| recorded_by | varchar(40)  | YES  |     | NULL    |       |
| recorded_at | datetime     | YES  |     | NULL    |       |
| modified_by | varchar(40)  | YES  |     | NULL    |       |
| modified_at | datetime     | YES  |     | NULL    |       |
+-------------+--------------+------+-----+---------+-------+

aurora> describe sites;
+-------------+-------------+------+-----+---------+-------+
| Field       | Type        | Null | Key | Default | Extra |
+-------------+-------------+------+-----+---------+-------+
| site_id     | int         | NO   | PRI | NULL    |       |
| study_id    | int         | YES  | MUL | NULL    |       |
| site_number | varchar(10) | YES  |     | NULL    |       |
| name        | varchar(80) | YES  |     | NULL    |       |
| pi_name     | varchar(80) | YES  |     | NULL    |       |
| city        | varchar(60) | YES  |     | NULL    |       |
| state       | char(2)     | YES  |     | NULL    |       |
+-------------+-------------+------+-----+---------+-------+

aurora> describe studies;
+-----------------+--------------+------+-----+---------+-------+
| Field           | Type         | Null | Key | Default | Extra |
+-----------------+--------------+------+-----+---------+-------+
| study_id        | int          | NO   | PRI | NULL    |       |
| protocol_number | varchar(30)  | YES  |     | NULL    |       |
| title           | varchar(200) | YES  |     | NULL    |       |
| drug_name       | varchar(80)  | YES  |     | NULL    |       |
| phase           | varchar(10)  | YES  |     | NULL    |       |
| sponsor         | varchar(80)  | YES  |     | NULL    |       |
| status          | varchar(30)  | YES  |     | NULL    |       |
| start_date      | date         | YES  |     | NULL    |       |
| data_lock_date  | date         | YES  |     | NULL    |       |
+-----------------+--------------+------+-----+---------+-------+

aurora> describe subjects;
+-----------------+-------------+------+-----+---------+-------+
| Field           | Type        | Null | Key | Default | Extra |
+-----------------+-------------+------+-----+---------+-------+
| subject_id      | int         | NO   | PRI | NULL    |       |
| study_id        | int         | YES  | MUL | NULL    |       |
| site_id         | int         | YES  | MUL | NULL    |       |
| subject_code    | varchar(20) | YES  |     | NULL    |       |
| arm             | varchar(20) | YES  |     | NULL    |       |
| enrollment_date | date        | YES  |     | NULL    |       |
| status          | varchar(20) | YES  |     | NULL    |       |
+-----------------+-------------+------+-----+---------+-------+
```

The `aurora_trials` database appears to be a **clinical trial management and research data database**. It stores **study protocols, participating research sites, enrolled subjects, clinical measurements, adverse events, and records of changes made to study data**. This database is particularly relevant to **clinical research compliance, clinical data integrity, pharmacovigilance, and security investigations involving research records**.

The `information_schema` and `performance_schema` is MSSQL default databases, we don't need to focus much about these. OK, enough yapping about databases, let's head straight to the challenges.

# `Admitted Under Another Name`

> *DEADFACE dumped the patient registry from Aurora Health. Buried in it is one high-profile patient who checked in under a fake name — **the staff quietly flagged the record as a VIP**. Access the database, find that patient, and report their real Medical Record Number (MRN).*

The only field that mentioned the **VIP record** is `is_vip` field in `patients` table, `aurora_ehr` database. The default value of `is_vip` is 0, so we need to find the patient who has `is_vip = 1`

```sql
aurora> use aurora_ehr;
Database changed

aurora> select mrn, is_vip from patients
    -> where is_vip = 1;
+------------+--------+
| mrn        | is_vip |
+------------+--------+
| AH-0044719 |      1 |
+------------+--------+
```

**Flag: :spoiler[deadface{AH-0044719}]**

# `Schedule of Concern`

> ***Aurora Health's pharmacy** formulary was in the DEADFACE leak. Before investigators can assess how exposed the controlled-substance supply is, they need a baseline: **how many of the formulary's drugs are the most tightly regulated class — DEA Schedule II?***

In the `drugs` table of `aurora_pharmacy` database, we have a field called `dea_schedule`, which related to the **DEA Schedule** mentioned in the description of the challenge. All we need to do is to count how many of them which have `dea_schedule = 'II'`, or **DEA Schedule II**.

```sql
aurora> use aurora_pharmacy;
Database changed

aurora> select count(drug_id) from drugs
    -> where dea_schedule = 'II';
+----------------+
| count(drug_id) |
+----------------+
|              9 |
+----------------+
```
**Flag: :spoiler[deadface{9}]**

# `The Attending`

> *Stay on the VIP. The patient flagged `is_vip = 1` in Aurora's `patients` table had exactly one **inpatient admission in November 2025**. We suspect DEADFACE wants to know which physician signed off on that stay — it's the **first name in the chain they leaned on**. Identify the **attending provider** for that admission and report their system username.*

We have to trace back to `patients` table to know exactly which `patient_id` of that patient is. 

We already know that this patient has **inpatient admission in November 2025**, which related to `encouter_type` and `admit_date` fields in `encounuters` table, so that we need to filter record(s) that have `encouter_type = 'inpatient'` and `admit_date` between **the first and the last day** of `Nov 2025`. 

Then, join this result with `providers` table to know exactly which `username` of the result is.

```sql
aurora> use aurora_ehr;
Database changed

aurora> select patient_id, is_vip from patients
    -> where is_vip = 1;
+------------+--------+
| patient_id | is_vip |
+------------+--------+
|       1007 |      1 |
+------------+--------+

aurora> select encounter_id, patient_id, encounter_type, attending_provider_id, username, admit_date
    -> from encounters
    -> join providers on providers.provider_id = encounters.attending_provider_id
    -> where patient_id = 1007
    -> and encounter_type = 'inpatient'
    -> and admit_date >= '2025-11-01' and admit_date < '2025-12-01';
+--------------+------------+----------------+-----------------------+----------+
| encounter_id | patient_id | encounter_type | attending_provider_id | username |
+--------------+------------+----------------+-----------------------+----------+
|         5017 |       1007 | Inpatient      |                     5 | mreyes   |
+--------------+------------+----------------+-----------------------+----------+
+------------+
| admit_date |
+------------+
| 2025-11-14 |
+------------+
```

**Flag: :spoiler[deadface{mreyes}]**

# `Prying Eyes`

> *Aurora Health **logs every time a staff member opens a patient chart**. Someone was watching the VIP a little too closely. Find the **user account that accessed the VIP patient's chart more times than any other account**, and report their username. You'll need the **VIP's MRN first from Admitted Under Another Name**. The audit log references patients by that **same MRN.***

As what we had found in the `Admitted Under Another Name` challenge, we already had the `mrn` of that VIP user. Using that code to find all user related to that `patient_mrn` in `access_log` table of `aurora_audit` database. Join that with the `users` table, count how many times user appears, and query the `username` of that user.

```sql
aurora> use aurora_audit;
Database changed

aurora> select username, count(*) from access_log
    -> join users using (user_id)
    -> where patient_mrn = 'AH-0044719'
    -> group by username
    -> order by count(*) desc;
+-------------+----------+
| username    | count(*) |
+-------------+----------+
| rborden     |       47 |
| mreyes_ehr  |        5 |
| ebaker7     |        2 |
| manderson12 |        2 |
| cyoung18    |        1 |
| csanchez6   |        1 |
+-------------+----------+
```

**Flag: :spoiler[deadface{rborden}]**

# `The Original Reading`

> *Aurora Pharmaceuticals ran a Phase III trial for a drug called Veltrexa, and the trial's EDC (electronic data capture) system **keeps a full audit trail of every edit in a data_changes table**. Most entries are routine source-data corrections — but exactly **one rewrote a primary efficacy endpoint**, quietly **changing the number to make the drug look like it worked**. Recover the original value that was overwritten.*

The only table that we need to focus is `data_changes` table in `aurora_trials` database. The description clearly stated that there is only one row that has changed values, meaning that row has both `new_value` and `old_value` fields having numeric values. So that, we have to check if the **"numeric checking" regex** having in both fields is correct or not.

```sql
aurora> use aurora_trials;
Database changed

aurora> select * from data_changes
    -> where old_value regexp '^[+-]?[0-9]+(\\.[0-9]+)?$'
    -> and new_value regexp '^[+-]?[0-9]+(\\.[0-9]+)?$';
+-----------+----------+------------+------------+------------------------+
| change_id | study_id | table_name | record_ref | field_name             |
+-----------+----------+------------+------------+------------------------+
|    500001 |        1 | results    | VELT-0137  | primary_efficacy_delta |
+-----------+----------+------------+------------+------------------------+
+-----------+-----------+------------+---------------------+
| old_value | new_value | changed_by | changed_at          |
+-----------+-----------+------------+---------------------+
| 2.3       | 6.0       | mreyes     | 2025-12-06 23:14:00 |
+-----------+-----------+------------+---------------------+
+------------------------------+
| reason                       |
+------------------------------+
| Query resolution per monitor |
+------------------------------+
```

**Flag: :spoiler[deadface{2.3}]**

# `Heavy Hand`

> *One Aurora **prescriber dispensed** far more **Schedule II medication** than anyone else in the **final quarter of 2025** — the classic signature of drug diversion. Using the **aurora_pharmacy database**, find the prescriber with the **highest total quantity of Schedule II medication dispensed between 2025-10-01 and 2025-12-31**, and report their DEA number.*

The statement in this challenge is very clearly. The only problem is that: How we can get from `prescribers` table to `dispenses` table to get the `quantity_dispensed` number for each prescriber? First, we have to list down all the relationships that are existing in this database.

- `prescribers.prescriber_id = prescriptions.prescriber_id` `(1:N)`
- `drugs.drug_id = prescriptions.drug_id` `(1:N)`
- `prescriptions.rx_id = dispenses.rx_id` `(1:N)`
- `pharmacists.pharmacist_id = dispenses.pharmacist_id` `(1:N)` *(not necessary in this challenge)*

Having all of this relationships, we will join them together to have the result.

```sql
aurora> use aurora_pharmacy;
Database changed

aurora> select p.prescriber_id, p.dea_number, sum(d.quantity_dispensed) as total
    -> from dispenses d
    -> join prescriptions using (rx_id)
    -> join drugs using (drug_id)
    -> join prescribers p using (prescriber_id)
    -> where dea_schedule = 'II'
    -> and d.dispensed_at >= '2025-10-01'
    -> and d.dispensed_at < '2026-01-01'
    -> group by p.prescriber_id, p.dea_number
    -> order by total desc;
+---------------+------------+-------+
| prescriber_id | dea_number | total |
+---------------+------------+-------+
|             2 | BR2938471  |  5220 |
|            12 | BR2340466  |   150 |
|             4 | BP9010482  |    90 |
|             3 | RZ6578160  |    90 |
|             1 | MR5041935  |    90 |
|             8 | RC6458836  |    90 |
|            11 | AB4178675  |    60 |
|             6 | PK6658266  |    60 |
|             9 | FZ8435976  |    60 |
|            13 | AU8821621  |    30 |
|            14 | BA2091836  |    30 |
|            15 | RC2345436  |    30 |
|            10 | BL2479020  |    30 |
|             5 | FH5662369  |    30 |
+---------------+------------+-------+
```

**Flag: :spoiler[deadface{BR2938471}]**

# `After the Lock`

> *Once a clinical trial's database is locked, results are frozen — any edit after the data-lock date is a protocol violation and a fingerprint of tampering. Aurora Health **recorded the official lock date** for the Veltrexa study **right in the studies table**. Find **the subject whose primary efficacy result (measure = 'primary_efficacy_delta') was modified after the study's data-lock date**, and report their subject code.*

This challenge is more simple than `Heavy Hand`, or at least it is. 

Because the description declared very clearly that we need to focus on `measure` and `modified_at` fields in the `results` table and `data_lock_date` field in `studies`. These tables have the relationship with `subjects` table through `study_id` and `subject_id`. Just only 3 tables, less join query than last challenge, lol.

```sql
aurora> use aurora_trials
Database changed

aurora> select study_id, subject_id, subject_code, result_id,  measure, modified_at, data_lock_date
    -> from studies
    -> join subjects using (study_id)
    -> join results using (subject_id)
    -> where measure = 'primary_efficacy_delta'
    -> and modified_at > data_lock_date;
+----------+------------+--------------+-----------+------------------------+
| study_id | subject_id | subject_code | result_id | measure                |
+----------+------------+--------------+-----------+------------------------+
|        1 |        137 | VELT-0137    |    200058 | primary_efficacy_delta |
+----------+------------+--------------+-----------+------------------------+
+---------------------+----------------+
| modified_at         | data_lock_date |
+---------------------+----------------+
| 2025-12-06 23:14:00 | 2025-12-01     |
+---------------------+----------------+
```

**Flag: :spoiler[deadface{VELT-0137}]**

# `Ghost in the Registry`

> *Diverted narcotics need a paper trail that leads nowhere. Investigators suspect a fabricated patient — one who is **issued controlled-substance prescriptions** but has **never actually been seen for a single clinical encounter**. Aurora uses one enterprise **patient_id across all of its systems**, so records join across databases. Find **the patient who has at least one Schedule II prescription but zero encounters in aurora_ehr**, and report their MRN.*

This time, it is not only using 1 database, but multiple of them. There are only 3 tables that related to the statement of this challenge:

- `aurora_ehr.patients`: for the result of the challenge (MRN code)
- `aurora_pharmacy.prescriptions`: for the prescription count
- `aurora_pharmacy.drugs`: for checking the "Schedule II" drug

Also, we need to check that the `patient_id` of that patient is not exists in the `aurora_ehr.encounter`

```sql
aurora> select distinct p.mrn
    -> from aurora_ehr.patients p
    -> join aurora_pharmacy.prescriptions using (patient_id)
    -> join aurora_pharmacy.drugs using (drug_id)
    -> where dea_schedule = 'II'
    -> and not exists (select 1 from aurora_ehr.encounters e where e.patient_id = p.patient_id);
+------------+
| mrn        |
+------------+
| AH-0090001 |
+------------+
```

**Flag: :spoiler[deadface{AH-0090001}]**

# `Upon the Throne`

> *Pull the threads together. Aurora's breach was not random: an insider clerk snooped a gubernatorial candidate's chart to build kompromat, and a diversion-flagged physician was coerced into faking the Veltrexa trial that would decide a drug's approval. Both insiders were **being run by the same DEADFACE handler**, whose codename was recovered in a **compromised-account field (handler_ref)** on each side of the house: **the audit-system users and the EHR providers**. **Many handler codenames appear across those two tables** - around fifteen on each side, so there is no obvious one to guess - but **only one appears in both users and providers: the single operative managing an insider on each side**. Find that codename.*

Likely from the previous challenge, all we need to check tables across all databases. These are the `aurora_audit.users` table and `aurora_ehr.providers` table. The question is state clearly in the description of the challenge: Do they the same `handler_ref` existing in both table?

```sql
aurora> select handler_ref
    -> from aurora_audit.users
    -> join aurora_ehr.providers using (handler_ref)
    -> where handler_ref is not null
    -> group by handler_ref;
+-------------+
| handler_ref |
+-------------+
| REVENANT-7  |
+-------------+
```

**Flag: :spoiler[deadface{REVENANT-7}]**

# `Two Places at Once`

> *Aurora Health's incident-response team knows what DEADFACE did. They still don't know how they got in - until DEADFACE bragged about it. This post surfaced on the GhostTown forum. **One legitimate account, used from two places at once**. Find the compromised account - **the one whose login shows up on two different workstations at the very same timestamp**, over and over. Report that account's username.*

Based on the information of the challenge, we can clearly see that we need to find the `username` field in the `users` table, that having two (or more) different `workstation` field at same `accessed_at` field in `access_log` table. These tables are in the same `aurora_audit` database, so no need to link to other database.

```sql
aurora> use aurora_audit;
Database changed

aurora> select username
    -> from users
    -> join access_log using (user_id)
    -> group by username, accessed_at
    -> having count(distinct workstation) >= 2;
+----------+
| username |
+----------+
| kbhatt   |
+----------+
```

**Flag: :spoiler[deadface{kbhatt}]**

# `Too Good to be True`

> *The post-lock edit wasn't the only fabrication in the **Veltrexa trial**. **One subject's recorded efficacy improvement** is a statistical impossibility — it sits **more than three standard deviations above the study-wide mean** for the primary endpoint, a telltale sign that a number was invented rather than measured. Identify that outlier subject and report their subject code.*

The challenge said that we need to find the `subject_code` field in `subjects` table, that related to Veltrexa trial, which means `Veltrexa (velcoreaxine)` `drug_name` in `stuides` table, and also it need to be efficacy improvement, meaning `primary_efficacy_delta` `measure` in `results` table.

One important thing here is that, the `value` need to be **more than three standard deviations above the study-wide mean**. Due to [MySQL aggregate function](https://dev.mysql.com/doc/refman/9.7/en/aggregate-functions.html), it can be expressed as `(3 * stddev(value)) + avg(mean)`, calculated through all the data of these 3 tables. So that, we need to find the `subeject_code` that have the `value` larger than that expression.

```sql
aurora> use aurora_trials;
Database changed

aurora> with joined as (
    ->     select subject_id, subject_code, value
    ->     from results
    ->     join subjects using (subject_id)
    ->     join studies using (study_id)
    ->     where drug_name = 'Veltrexa (velcoraxine)' and measure = 'primary_efficacy_delta'
    -> )
    -> select subject_code 
    -> from efficacy
    -> where value > (select (3 * stddev(value)) + avg(value) from efficacy);
+--------------+
| subject_code |
+--------------+
| VELT-0148    |
+--------------+
```

> **Post-match thought**
>
> After the final wave of this CTF (around midnight in my time zone), I headed straight to bed (I was exhausted by then, lol). Consequently, I couldn’t get around to writing this writeup immediately after the event concluded.
>
> I really appreciate how well this CTF was - from the mechanics of the challenges to the storytelling woven into each challenge description. One minor regret is that the higher-point challenges didn’t offer more complex SQL tasks, such as Window Functions query, etc. Nevertheless, I hold the quality of this year’s challenges in very high regard. I truly hope to see more content like this next year. 
>
> Thanks for giving me the motivation to start playing CTF again. o7