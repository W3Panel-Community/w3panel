package sqldump

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func names(objects []Object) string {
	var out []string
	for _, o := range objects {
		n := o.Name
		if o.Schema != "" {
			n = o.Schema + "." + n
		}
		out = append(out, [...]string{"", "routine ", "trigger ", "event "}[o.Class]+n)
	}
	return strings.Join(out, ",")
}

func scan(t *testing.T, dump string, pg bool) *Summary {
	t.Helper()
	// Lecture octet par octet : aucune décision ne dépend du découpage des lectures.
	s, err := Scan(iotestOneByte{strings.NewReader(dump)}, Options{PostgreSQL: pg, Database: "shop"})
	if err != nil {
		t.Fatalf("%v\n%s", err, dump)
	}
	return s
}

type iotestOneByte struct{ r io.Reader }

func (o iotestOneByte) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

const mysqldump = "/*M!999999\\- enable the sandbox mode */ \n" +
	"-- MariaDB dump 10.19 ; CREATE TABLE piege (a int);\n--\n" +
	"/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;\n" +
	"DROP TABLE IF EXISTS `clients`;\n" +
	"/*!40101 SET character_set_client = utf8 */;\n" +
	"CREATE TABLE `clients` (\n  `id` int(11) NOT NULL,\n  `nom` text DEFAULT 'a;b' COMMENT 'l''un; \\'deux\\' ',\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB;\n" +
	"LOCK TABLES `clients` WRITE;\n" +
	"/*!40000 ALTER TABLE `clients` DISABLE KEYS */;\n" +
	"INSERT INTO `clients` VALUES (1,'; DROP TABLE `autre`; -- \\\\'),(2,\"x\\\";/*\");\n" +
	"UNLOCK TABLES;\n" +
	"SET @saved_cs_client     = @@character_set_client;\n" +
	"/*!50001 CREATE VIEW `v_clients` AS SELECT\n 1 AS `id` */;\n" +
	"DELIMITER ;;\n" +
	"/*!50003 CREATE*/ /*!50017 DEFINER=`u`@`%`*/ /*!50003 TRIGGER `maj` BEFORE INSERT ON `clients` FOR EACH ROW BEGIN\n  UPDATE `interne` SET a = 1; DELETE FROM `interne2`;\nEND */;;\n" +
	"DELIMITER ;\n" +
	"/*!50001 DROP VIEW IF EXISTS `v_clients`*/;\n" +
	"/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=`u`@`%` SQL SECURITY DEFINER */\n/*!50001 VIEW `v_clients` AS select 1 AS `id` */;\n" +
	"-- Dump completed on 2026-12-31\n"

func TestScanMysqldump(t *testing.T) {
	s := scan(t, mysqldump, false)
	if got := names(s.Objects); got != "clients,v_clients,trigger maj" || s.Created == 0 {
		t.Fatalf("%q, %d créés", got, s.Created)
	}
}

func TestScanMySQLStatements(t *testing.T) {
	for dump, want := range map[string]string{
		"create table if not exists shop.Commandes(a int)":                                                              "Commandes",
		"CREATE TABLE a(x int);# c'est un commentaire\nCREATE TABLE b(x int);":                                          "a,b",
		"DROP TABLE IF EXISTS a, `b c`, shop.d; TRUNCATE e; TRUNCATE TABLE f;":                                          "a,b c,d,e,f",
		"RENAME TABLE a TO b, c TO d;":                                                                                  "a,b,c,d",
		"INSERT IGNORE INTO a VALUES (1); REPLACE INTO b SELECT 1; UPDATE c SET x=1":                                    "a,b,c",
		"DELETE FROM a; DELETE LOW_PRIORITY b FROM b JOIN c;":                                                           "a,b",
		"ALTER TABLE a RENAME b; ALTER IGNORE TABLE c ADD d int;":                                                       "a,c",
		"CREATE UNIQUE INDEX i ON a (x); DROP INDEX i ON b;":                                                            "a,b",
		"DROP TRIGGER IF EXISTS tr; DROP PROCEDURE IF EXISTS p; DROP EVENT e;":                                          "trigger tr,routine p,event e",
		"CREATE TEMPORARY TABLE tmp (a int); DROP TEMPORARY TABLE tmp; SELECT 1;":                                       "",
		"CREATE TABLE a (x int -- fin; DROP TABLE b\n); select 1--2; drop table c;":                                     "a,c",
		"DELIMITER $$\nCREATE FUNCTION f() RETURNS int BEGIN DROP TABLE x; END$$\nDELIMITER ;\nCREATE TABLE a (x int);": "routine f,a",
		"DELIMITER //\nCREATE PROCEDURE p() BEGIN /* ; */ INSERT INTO x VALUES (1); END//\nDELIMITER ;":                 "routine p",
		"LOAD DATA LOCAL INFILE 'x' INTO TABLE a;":                                                                      "a",
		"CREATE DATABASE IF NOT EXISTS `shop` DEFAULT CHARACTER SET utf8mb4; USE `shop`; CREATE TABLE a (x int);":       "a",
		"ALTER DATABASE `shop` CHARACTER SET utf8mb4; ALTER DATABASE CHARACTER SET utf8mb4;":                            "",
		"\xef\xbb\xbfCREATE TABLE \"a\" (x int)":                                                                        "a",
		"CREATE TABLE `a``b` (x int)":                                                                                   "a`b",
	} {
		if got := names(scan(t, dump, false).Objects); got != want {
			t.Errorf("%q : %q, attendu %q", dump, got, want)
		}
	}
}

const pgdump = `--
-- PostgreSQL database dump
--

\restrict 8sdfHJK

SET statement_timeout = 0;
SELECT pg_catalog.set_config('search_path', '', false);

ALTER TABLE IF EXISTS ONLY public.orders DROP CONSTRAINT IF EXISTS orders_client_fkey;
DROP TRIGGER IF EXISTS maj ON public.clients;
DROP INDEX IF EXISTS public.clients_nom_idx;
ALTER TABLE IF EXISTS public.clients ALTER COLUMN id DROP DEFAULT;
DROP SEQUENCE IF EXISTS public.clients_id_seq;
DROP TABLE IF EXISTS public.clients;
DROP FUNCTION IF EXISTS public.f();
CREATE FUNCTION public.f() RETURNS trigger
    LANGUAGE plpgsql
    AS $_$ BEGIN DROP TABLE interne; IF $1 THEN END IF; RETURN NEW; END; $_$;
CREATE FUNCTION public.g(a integer) RETURNS integer
    BEGIN ATOMIC
     SELECT CASE WHEN a > 0 THEN 1 ELSE 2 END;
     INSERT INTO interne VALUES (1);
END;
CREATE TABLE public.clients (
    id integer NOT NULL,
    nom text DEFAULT E'l\'un; DROP TABLE x;'::text, chemin text DEFAULT 'c:\'
);
COPY public.clients (id, nom) FROM stdin;
1	'; DROP TABLE autre; "
2	\N
\.

CREATE MATERIALIZED VIEW public.mv AS SELECT 1;
CREATE UNIQUE INDEX clients_nom_idx ON public.clients USING btree (nom);
/* a /* b */ DROP TABLE commentaire; */
CREATE TABLE "Majuscule" (a int);
CREATE UNLOGGED TABLE Minuscule (a int);
\unrestrict 8sdfHJK
`

func TestScanPgDump(t *testing.T) {
	s := scan(t, pgdump, true)
	want := "public.orders,public.clients,public.clients_nom_idx,public.clients_id_seq,public.mv,Majuscule,minuscule"
	if got := names(s.Objects); got != want || s.Created != 4 {
		t.Fatalf("%q, %d créés, attendu %q", got, s.Created, want)
	}
}

func TestScanForbidden(t *testing.T) {
	for dump, want := range map[string]string{
		"USE autre;":                                 "USE autre",
		"use `autre`":                                "USE autre",
		"CREATE DATABASE IF NOT EXISTS autre":        "CREATE DATABASE autre",
		"/*!40000 DROP DATABASE IF EXISTS `shop`*/;": "DROP DATABASE",
		"DROP SCHEMA shop":                           "DROP SCHEMA",
		"INSERT INTO `autre`.`t` VALUES (1);":        "INSERT … autre.t",
		"CREATE TABLE autre.t (a int)":               "CREATE … autre.t",
	} {
		checkForbidden(t, dump, want, false)
	}
	for dump, want := range map[string]string{
		`\connect autre` + "\nCREATE TABLE a (x int);": `\connect autre`,
		`SELECT 1 \! id`:              `\! id`,
		`\copy a from '/etc/passwd'`:  `\copy a from '/etc/passwd'`,
		"DROP TYPE t CASCADE":         "DROP TYPE … CASCADE",
		"DROP SCHEMA public CASCADE;": "DROP SCHEMA … CASCADE",
		"DROP OWNED BY x":             "DROP OWNED",
		"DROP DATABASE shop":          "DROP DATABASE",
		"CREATE DATABASE shop":        "CREATE DATABASE",
	} {
		checkForbidden(t, dump, want, true)
	}
	if got := names(scan(t, "DROP TABLE a CASCADE; DROP SCHEMA IF EXISTS x; CREATE SCHEMA x;", true).Objects); got != "a" {
		t.Error(got)
	}
}

func checkForbidden(t *testing.T, dump, want string, pg bool) {
	t.Helper()
	_, err := Scan(strings.NewReader(dump), Options{PostgreSQL: pg, Database: "shop"})
	var f *ForbiddenError
	if !errors.As(err, &f) || f.Statement != want {
		t.Errorf("%q : %v, attendu %q", dump, err, want)
	}
}

// Une instruction plus longue que les tampons, et un dump coupé.
func TestScanLongAndTruncated(t *testing.T) {
	long := "INSERT INTO `a` VALUES " + strings.Repeat("(1,'"+strings.Repeat("x", 5000)+"'),", 200) + "(2,'');\nCREATE TABLE b (x int);"
	if got := names(scan(t, long, false).Objects); got != "a,b" {
		t.Error(got)
	}
	drop := "DROP TABLE t0"
	for range 999 {
		drop += ",`x`"
	}
	if got := names(scan(t, drop+",dernier", false).Objects); got != "t0,x,dernier" {
		t.Error(got)
	}
	if got := names(scan(t, "CREATE TABLE a (x int); INSERT INTO a VALUES ('coup", false).Objects); got != "a" {
		t.Error(got)
	}
	if s := scan(t, "PK\x03\x04\x00\x01 pas du SQL", false); s.Created != 0 || len(s.Objects) != 0 {
		t.Errorf("%+v", s)
	}
	boom := errors.New("lecture")
	if _, err := Scan(io.MultiReader(strings.NewReader("CREATE TABLE a"), errReader{boom}), Options{}); !errors.Is(err, boom) {
		t.Errorf("erreur de lecture perdue : %v", err)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestExisting(t *testing.T) {
	s := scan(t, "CREATE TABLE Users (a int); CREATE TABLE b (a int); CREATE PROCEDURE users() SELECT 1;", false)
	if got := names(s.Existing([]Object{{Name: "users"}, {Name: "autre"}}, false)); got != "Users" {
		t.Error(got)
	}
	if got := names(s.Existing([]Object{{Class: Routine, Name: "users"}}, false)); got != "routine users" {
		t.Error(got)
	}
	s = scan(t, `CREATE TABLE Users (a int); CREATE TABLE public."B" (a int); CREATE TABLE app.c (a int);`, true)
	present := []Object{{Schema: "app", Name: "users"}, {Schema: "public", Name: "b"}, {Schema: "public", Name: "c"}}
	if got := names(s.Existing(present, true)); got != "users" {
		t.Error(got)
	}
}
