PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE announcement (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, user_id INTEGER NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, hash VARCHAR(255) NOT NULL, subject VARCHAR(255) NOT NULL, url VARCHAR(255) NOT NULL, is_read BOOLEAN NOT NULL, CONSTRAINT FK_4DB9D91CA76ED395 FOREIGN KEY (user_id) REFERENCES user (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
CREATE TABLE api_token (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, name VARCHAR(255) NOT NULL, token VARCHAR(255) NOT NULL);
CREATE TABLE basic_auth (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, is_active BOOLEAN NOT NULL, user_name VARCHAR(128) DEFAULT NULL, password VARCHAR(128) DEFAULT NULL, whitelisted_ips CLOB DEFAULT NULL);
CREATE TABLE blocked_bot (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, site_id INTEGER NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, name VARCHAR(128) NOT NULL, CONSTRAINT FK_A550064AF6BD1646 FOREIGN KEY (site_id) REFERENCES site (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
CREATE TABLE blocked_ip (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, site_id INTEGER NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, ip VARCHAR(128) NOT NULL, CONSTRAINT FK_3B25854BF6BD1646 FOREIGN KEY (site_id) REFERENCES site (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
CREATE TABLE certificate (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, site_id INTEGER NOT NULL, uid VARCHAR(64) NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, expires_at DATETIME NOT NULL, default_certificate BOOLEAN NOT NULL, type VARCHAR(64) NOT NULL, csr CLOB DEFAULT NULL, private_key CLOB NOT NULL, certificate CLOB NOT NULL, certificate_chain CLOB DEFAULT NULL, challenge_type VARCHAR(16) DEFAULT NULL, CONSTRAINT FK_219CDA4AF6BD1646 FOREIGN KEY (site_id) REFERENCES site (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
CREATE TABLE config (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, "key" VARCHAR(128) NOT NULL, value CLOB NOT NULL);
INSERT INTO config VALUES(1,'site_access_default_password','0');
CREATE TABLE cron_job (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, site_id INTEGER NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, minute VARCHAR(16) NOT NULL, hour VARCHAR(16) NOT NULL, day VARCHAR(16) NOT NULL, month VARCHAR(16) NOT NULL, weekday VARCHAR(16) NOT NULL, command VARCHAR(255) NOT NULL, CONSTRAINT FK_8E6EB8EF6BD1646 FOREIGN KEY (site_id) REFERENCES site (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
INSERT INTO cron_job VALUES(1,1,'2026-11-01 10:00:00','2026-11-01 10:00:00','*/5','*','*','*','*','php /home/siteaa/htdocs/cron.php');
CREATE TABLE IF NOT EXISTS "database" (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, site_id INTEGER NOT NULL, database_server_id INTEGER DEFAULT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, name VARCHAR(255) NOT NULL, CONSTRAINT FK_C953062EF6BD1646 FOREIGN KEY (site_id) REFERENCES site (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE, CONSTRAINT FK_C953062EF57A233E FOREIGN KEY (database_server_id) REFERENCES database_server (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
INSERT INTO "database" VALUES(1,1,NULL,'2026-11-01 10:00:00','2026-11-01 10:00:00','siteaadb');
CREATE TABLE database_server (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, is_active BOOLEAN NOT NULL, is_default BOOLEAN NOT NULL, engine VARCHAR(64) NOT NULL, version VARCHAR(64) NOT NULL, host VARCHAR(255) NOT NULL, user_name VARCHAR(255) NOT NULL, password CLOB NOT NULL, certificate CLOB DEFAULT NULL, port INTEGER NOT NULL);
CREATE TABLE database_user (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, database_id INTEGER NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, user_name VARCHAR(255) NOT NULL, password CLOB NOT NULL, permissions VARCHAR(64) NOT NULL, CONSTRAINT FK_FFEE9405F0AA09DB FOREIGN KEY (database_id) REFERENCES "database" (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
CREATE TABLE event (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, created_at DATETIME NOT NULL, user_name VARCHAR(255) NOT NULL, user_role VARCHAR(255) NOT NULL, event_name VARCHAR(255) NOT NULL, event_data CLOB DEFAULT NULL, source_ip_address VARCHAR(255) DEFAULT NULL, user_agent CLOB DEFAULT NULL);
CREATE TABLE firewall_rule (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, port_range VARCHAR(255) NOT NULL, source VARCHAR(255) NOT NULL, description VARCHAR(255) DEFAULT NULL);
INSERT INTO firewall_rule VALUES(1,'2026-12-04 02:58:45','2026-12-04 02:58:45','80','0.0.0.0/0',NULL);
INSERT INTO firewall_rule VALUES(2,'2026-12-04 02:58:45','2026-12-04 02:58:45','80','::/0',NULL);
INSERT INTO firewall_rule VALUES(3,'2026-12-04 02:58:45','2026-12-04 02:58:45','443','0.0.0.0/0',NULL);
INSERT INTO firewall_rule VALUES(4,'2026-12-04 02:58:45','2026-12-04 02:58:45','443','::/0',NULL);
INSERT INTO firewall_rule VALUES(5,'2026-12-04 02:58:45','2026-12-04 02:58:45','8443','0.0.0.0/0',NULL);
INSERT INTO firewall_rule VALUES(6,'2026-12-04 02:58:45','2026-12-04 02:58:45','8443','::/0',NULL);
INSERT INTO firewall_rule VALUES(7,'2026-12-04 02:58:45','2026-12-04 02:58:45','22','0.0.0.0/0',NULL);
INSERT INTO firewall_rule VALUES(8,'2026-12-04 02:58:45','2026-12-04 02:58:45','22','::/0',NULL);
CREATE TABLE ftp_user (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, site_id INTEGER NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, user_name VARCHAR(128) NOT NULL, home_directory VARCHAR(255) NOT NULL, CONSTRAINT FK_7637DEE3F6BD1646 FOREIGN KEY (site_id) REFERENCES site (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
CREATE TABLE instance_cpu (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, created_at DATETIME NOT NULL, value INTEGER NOT NULL);
CREATE TABLE instance_disk_usage (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, created_at DATETIME NOT NULL, disk VARCHAR(32) NOT NULL, value INTEGER NOT NULL);
CREATE TABLE instance_load_average (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, created_at DATETIME NOT NULL, period INTEGER NOT NULL, value NUMERIC(5, 2) NOT NULL);
CREATE TABLE instance_memory (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, created_at DATETIME NOT NULL, value INTEGER NOT NULL);
CREATE TABLE nodejs_settings (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, site_id INTEGER NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, nodejs_version VARCHAR(32) NOT NULL, port INTEGER NOT NULL, app_socket BOOLEAN NOT NULL DEFAULT 1, CONSTRAINT FK_5EE5CF52F6BD1646 FOREIGN KEY (site_id) REFERENCES site (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
CREATE TABLE notification (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, hash VARCHAR(255) NOT NULL, severity INTEGER NOT NULL, subject VARCHAR(255) NOT NULL, message CLOB NOT NULL, url VARCHAR(255) DEFAULT NULL, is_read BOOLEAN NOT NULL);
CREATE TABLE php_settings (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, site_id INTEGER NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, php_version VARCHAR(32) NOT NULL, pool_port INTEGER NOT NULL, memory_limit VARCHAR(255) NOT NULL, max_execution_time VARCHAR(255) NOT NULL, max_input_time VARCHAR(255) NOT NULL, max_input_vars VARCHAR(255) NOT NULL, post_max_size VARCHAR(255) NOT NULL, upload_max_file_size VARCHAR(255) NOT NULL, additional_configuration CLOB DEFAULT NULL, CONSTRAINT FK_6E4D4475F6BD1646 FOREIGN KEY (site_id) REFERENCES site (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
CREATE TABLE python_settings (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, site_id INTEGER NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, python_version VARCHAR(16) NOT NULL, port INTEGER NOT NULL, app_socket BOOLEAN NOT NULL DEFAULT 1, CONSTRAINT FK_E02B3E9CF6BD1646 FOREIGN KEY (site_id) REFERENCES site (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
CREATE TABLE site (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, basic_auth_id INTEGER DEFAULT NULL, certificate_id INTEGER DEFAULT NULL, nodejs_settings_id INTEGER DEFAULT NULL, php_settings_id INTEGER DEFAULT NULL, python_settings_id INTEGER DEFAULT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, type VARCHAR(64) NOT NULL, domain_name VARCHAR(128) NOT NULL, root_directory VARCHAR(255) NOT NULL, user VARCHAR(64) NOT NULL, user_password VARCHAR(255) DEFAULT NULL, ssh_keys CLOB DEFAULT NULL, page_speed_enabled BOOLEAN NOT NULL, page_speed_settings CLOB DEFAULT NULL, vhost_template CLOB NOT NULL, application VARCHAR(64) DEFAULT NULL, allow_traffic_from_cloudflare_only BOOLEAN NOT NULL, varnish_cache BOOLEAN NOT NULL, reverse_proxy_url VARCHAR(128) DEFAULT NULL, CONSTRAINT FK_694309E46C181051 FOREIGN KEY (basic_auth_id) REFERENCES basic_auth (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE, CONSTRAINT FK_694309E499223FFD FOREIGN KEY (certificate_id) REFERENCES certificate (id) ON DELETE SET NULL NOT DEFERRABLE INITIALLY IMMEDIATE, CONSTRAINT FK_694309E4957BE2C6 FOREIGN KEY (nodejs_settings_id) REFERENCES nodejs_settings (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE, CONSTRAINT FK_694309E4A803D8C9 FOREIGN KEY (php_settings_id) REFERENCES php_settings (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE, CONSTRAINT FK_694309E47F316679 FOREIGN KEY (python_settings_id) REFERENCES python_settings (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
INSERT INTO site VALUES(1,NULL,NULL,NULL,NULL,NULL,'2026-11-01 10:00:00','2026-11-01 10:00:00','php','a.example.test','a.example.test','siteaa',NULL,NULL,0,NULL,'Generic',NULL,0,0,NULL);
INSERT INTO site VALUES(2,NULL,NULL,NULL,NULL,NULL,'2026-11-01 10:00:00','2026-11-01 10:00:00','php','b.example.test','b.example.test','sitebb',NULL,NULL,0,NULL,'Generic',NULL,0,0,NULL);
INSERT INTO site VALUES(3,NULL,NULL,NULL,NULL,NULL,'2026-11-01 10:00:00','2026-11-01 10:00:00','static','c.example.test','c.example.test','sitecc',NULL,NULL,0,NULL,'Static',NULL,0,0,NULL);
CREATE TABLE ssh_user (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, site_id INTEGER NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, user_name VARCHAR(128) NOT NULL, ssh_keys CLOB DEFAULT NULL, CONSTRAINT FK_684E5FD4F6BD1646 FOREIGN KEY (site_id) REFERENCES site (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
CREATE TABLE timezone (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, name VARCHAR(255) NOT NULL);
INSERT INTO timezone VALUES(1,'Africa/Abidjan');
INSERT INTO timezone VALUES(2,'Africa/Accra');
INSERT INTO timezone VALUES(3,'Africa/Addis_Ababa');
INSERT INTO timezone VALUES(4,'Africa/Algiers');
INSERT INTO timezone VALUES(5,'Africa/Asmara');
INSERT INTO timezone VALUES(6,'Africa/Bamako');
INSERT INTO timezone VALUES(7,'Africa/Bangui');
INSERT INTO timezone VALUES(8,'Africa/Banjul');
INSERT INTO timezone VALUES(9,'Africa/Bissau');
INSERT INTO timezone VALUES(10,'Africa/Blantyre');
INSERT INTO timezone VALUES(11,'Africa/Brazzaville');
INSERT INTO timezone VALUES(12,'Africa/Bujumbura');
INSERT INTO timezone VALUES(13,'Africa/Cairo');
INSERT INTO timezone VALUES(14,'Africa/Casablanca');
INSERT INTO timezone VALUES(15,'Africa/Ceuta');
INSERT INTO timezone VALUES(16,'Africa/Conakry');
INSERT INTO timezone VALUES(17,'Africa/Dakar');
INSERT INTO timezone VALUES(18,'Africa/Dar_es_Salaam');
INSERT INTO timezone VALUES(19,'Africa/Djibouti');
INSERT INTO timezone VALUES(20,'Africa/Douala');
INSERT INTO timezone VALUES(21,'Africa/El_Aaiun');
INSERT INTO timezone VALUES(22,'Africa/Freetown');
INSERT INTO timezone VALUES(23,'Africa/Gaborone');
INSERT INTO timezone VALUES(24,'Africa/Harare');
INSERT INTO timezone VALUES(25,'Africa/Johannesburg');
INSERT INTO timezone VALUES(26,'Africa/Juba');
INSERT INTO timezone VALUES(27,'Africa/Kampala');
INSERT INTO timezone VALUES(28,'Africa/Khartoum');
INSERT INTO timezone VALUES(29,'Africa/Kigali');
INSERT INTO timezone VALUES(30,'Africa/Kinshasa');
INSERT INTO timezone VALUES(31,'Africa/Lagos');
INSERT INTO timezone VALUES(32,'Africa/Libreville');
INSERT INTO timezone VALUES(33,'Africa/Lome');
INSERT INTO timezone VALUES(34,'Africa/Luanda');
INSERT INTO timezone VALUES(35,'Africa/Lubumbashi');
INSERT INTO timezone VALUES(36,'Africa/Lusaka');
INSERT INTO timezone VALUES(37,'Africa/Malabo');
INSERT INTO timezone VALUES(38,'Africa/Maputo');
INSERT INTO timezone VALUES(39,'Africa/Maseru');
INSERT INTO timezone VALUES(40,'Africa/Mbabane');
INSERT INTO timezone VALUES(41,'Africa/Mogadishu');
INSERT INTO timezone VALUES(42,'Africa/Monrovia');
INSERT INTO timezone VALUES(43,'Africa/Nairobi');
INSERT INTO timezone VALUES(44,'Africa/Ndjamena');
INSERT INTO timezone VALUES(45,'Africa/Niamey');
INSERT INTO timezone VALUES(46,'Africa/Nouakchott');
INSERT INTO timezone VALUES(47,'Africa/Ouagadougou');
INSERT INTO timezone VALUES(48,'Africa/Porto-Novo');
INSERT INTO timezone VALUES(49,'Africa/Sao_Tome');
INSERT INTO timezone VALUES(50,'Africa/Tripoli');
INSERT INTO timezone VALUES(51,'Africa/Tunis');
INSERT INTO timezone VALUES(52,'Africa/Windhoek');
INSERT INTO timezone VALUES(53,'America/Adak');
INSERT INTO timezone VALUES(54,'America/Anchorage');
INSERT INTO timezone VALUES(55,'America/Anguilla');
INSERT INTO timezone VALUES(56,'America/Antigua');
INSERT INTO timezone VALUES(57,'America/Araguaina');
INSERT INTO timezone VALUES(58,'America/Argentina/Buenos_Aires');
INSERT INTO timezone VALUES(59,'America/Argentina/Catamarca');
INSERT INTO timezone VALUES(60,'America/Argentina/Cordoba');
INSERT INTO timezone VALUES(61,'America/Argentina/Jujuy');
INSERT INTO timezone VALUES(62,'America/Argentina/La_Rioja');
INSERT INTO timezone VALUES(63,'America/Argentina/Mendoza');
INSERT INTO timezone VALUES(64,'America/Argentina/Rio_Gallegos');
INSERT INTO timezone VALUES(65,'America/Argentina/Salta');
INSERT INTO timezone VALUES(66,'America/Argentina/San_Juan');
INSERT INTO timezone VALUES(67,'America/Argentina/San_Luis');
INSERT INTO timezone VALUES(68,'America/Argentina/Tucuman');
INSERT INTO timezone VALUES(69,'America/Argentina/Ushuaia');
INSERT INTO timezone VALUES(70,'America/Aruba');
INSERT INTO timezone VALUES(71,'America/Asuncion');
INSERT INTO timezone VALUES(72,'America/Atikokan');
INSERT INTO timezone VALUES(73,'America/Bahia');
INSERT INTO timezone VALUES(74,'America/Bahia_Banderas');
INSERT INTO timezone VALUES(75,'America/Barbados');
INSERT INTO timezone VALUES(76,'America/Belem');
INSERT INTO timezone VALUES(77,'America/Belize');
INSERT INTO timezone VALUES(78,'America/Blanc-Sablon');
INSERT INTO timezone VALUES(79,'America/Boa_Vista');
INSERT INTO timezone VALUES(80,'America/Bogota');
INSERT INTO timezone VALUES(81,'America/Boise');
INSERT INTO timezone VALUES(82,'America/Cambridge_Bay');
INSERT INTO timezone VALUES(83,'America/Campo_Grande');
INSERT INTO timezone VALUES(84,'America/Cancun');
INSERT INTO timezone VALUES(85,'America/Caracas');
INSERT INTO timezone VALUES(86,'America/Cayenne');
INSERT INTO timezone VALUES(87,'America/Cayman');
INSERT INTO timezone VALUES(88,'America/Chicago');
INSERT INTO timezone VALUES(89,'America/Chihuahua');
INSERT INTO timezone VALUES(90,'America/Ciudad_Juarez');
INSERT INTO timezone VALUES(91,'America/Costa_Rica');
INSERT INTO timezone VALUES(92,'America/Coyhaique');
INSERT INTO timezone VALUES(93,'America/Creston');
INSERT INTO timezone VALUES(94,'America/Cuiaba');
INSERT INTO timezone VALUES(95,'America/Curacao');
INSERT INTO timezone VALUES(96,'America/Danmarkshavn');
INSERT INTO timezone VALUES(97,'America/Dawson');
INSERT INTO timezone VALUES(98,'America/Dawson_Creek');
INSERT INTO timezone VALUES(99,'America/Denver');
INSERT INTO timezone VALUES(100,'America/Detroit');
INSERT INTO timezone VALUES(101,'America/Dominica');
INSERT INTO timezone VALUES(102,'America/Edmonton');
INSERT INTO timezone VALUES(103,'America/Eirunepe');
INSERT INTO timezone VALUES(104,'America/El_Salvador');
INSERT INTO timezone VALUES(105,'America/Fort_Nelson');
INSERT INTO timezone VALUES(106,'America/Fortaleza');
INSERT INTO timezone VALUES(107,'America/Glace_Bay');
INSERT INTO timezone VALUES(108,'America/Goose_Bay');
INSERT INTO timezone VALUES(109,'America/Grand_Turk');
INSERT INTO timezone VALUES(110,'America/Grenada');
INSERT INTO timezone VALUES(111,'America/Guadeloupe');
INSERT INTO timezone VALUES(112,'America/Guatemala');
INSERT INTO timezone VALUES(113,'America/Guayaquil');
INSERT INTO timezone VALUES(114,'America/Guyana');
INSERT INTO timezone VALUES(115,'America/Halifax');
INSERT INTO timezone VALUES(116,'America/Havana');
INSERT INTO timezone VALUES(117,'America/Hermosillo');
INSERT INTO timezone VALUES(118,'America/Indiana/Indianapolis');
INSERT INTO timezone VALUES(119,'America/Indiana/Knox');
INSERT INTO timezone VALUES(120,'America/Indiana/Marengo');
INSERT INTO timezone VALUES(121,'America/Indiana/Petersburg');
INSERT INTO timezone VALUES(122,'America/Indiana/Tell_City');
INSERT INTO timezone VALUES(123,'America/Indiana/Vevay');
INSERT INTO timezone VALUES(124,'America/Indiana/Vincennes');
INSERT INTO timezone VALUES(125,'America/Indiana/Winamac');
INSERT INTO timezone VALUES(126,'America/Inuvik');
INSERT INTO timezone VALUES(127,'America/Iqaluit');
INSERT INTO timezone VALUES(128,'America/Jamaica');
INSERT INTO timezone VALUES(129,'America/Juneau');
INSERT INTO timezone VALUES(130,'America/Kentucky/Louisville');
INSERT INTO timezone VALUES(131,'America/Kentucky/Monticello');
INSERT INTO timezone VALUES(132,'America/Kralendijk');
INSERT INTO timezone VALUES(133,'America/La_Paz');
INSERT INTO timezone VALUES(134,'America/Lima');
INSERT INTO timezone VALUES(135,'America/Los_Angeles');
INSERT INTO timezone VALUES(136,'America/Lower_Princes');
INSERT INTO timezone VALUES(137,'America/Maceio');
INSERT INTO timezone VALUES(138,'America/Managua');
INSERT INTO timezone VALUES(139,'America/Manaus');
INSERT INTO timezone VALUES(140,'America/Marigot');
INSERT INTO timezone VALUES(141,'America/Martinique');
INSERT INTO timezone VALUES(142,'America/Matamoros');
INSERT INTO timezone VALUES(143,'America/Mazatlan');
INSERT INTO timezone VALUES(144,'America/Menominee');
INSERT INTO timezone VALUES(145,'America/Merida');
INSERT INTO timezone VALUES(146,'America/Metlakatla');
INSERT INTO timezone VALUES(147,'America/Mexico_City');
INSERT INTO timezone VALUES(148,'America/Miquelon');
INSERT INTO timezone VALUES(149,'America/Moncton');
INSERT INTO timezone VALUES(150,'America/Monterrey');
INSERT INTO timezone VALUES(151,'America/Montevideo');
INSERT INTO timezone VALUES(152,'America/Montserrat');
INSERT INTO timezone VALUES(153,'America/Nassau');
INSERT INTO timezone VALUES(154,'America/New_York');
INSERT INTO timezone VALUES(155,'America/Nome');
INSERT INTO timezone VALUES(156,'America/Noronha');
INSERT INTO timezone VALUES(157,'America/North_Dakota/Beulah');
INSERT INTO timezone VALUES(158,'America/North_Dakota/Center');
INSERT INTO timezone VALUES(159,'America/North_Dakota/New_Salem');
INSERT INTO timezone VALUES(160,'America/Nuuk');
INSERT INTO timezone VALUES(161,'America/Ojinaga');
INSERT INTO timezone VALUES(162,'America/Panama');
INSERT INTO timezone VALUES(163,'America/Paramaribo');
INSERT INTO timezone VALUES(164,'America/Phoenix');
INSERT INTO timezone VALUES(165,'America/Port-au-Prince');
INSERT INTO timezone VALUES(166,'America/Port_of_Spain');
INSERT INTO timezone VALUES(167,'America/Porto_Velho');
INSERT INTO timezone VALUES(168,'America/Puerto_Rico');
INSERT INTO timezone VALUES(169,'America/Punta_Arenas');
INSERT INTO timezone VALUES(170,'America/Rankin_Inlet');
INSERT INTO timezone VALUES(171,'America/Recife');
INSERT INTO timezone VALUES(172,'America/Regina');
INSERT INTO timezone VALUES(173,'America/Resolute');
INSERT INTO timezone VALUES(174,'America/Rio_Branco');
INSERT INTO timezone VALUES(175,'America/Santarem');
INSERT INTO timezone VALUES(176,'America/Santiago');
INSERT INTO timezone VALUES(177,'America/Santo_Domingo');
INSERT INTO timezone VALUES(178,'America/Sao_Paulo');
INSERT INTO timezone VALUES(179,'America/Scoresbysund');
INSERT INTO timezone VALUES(180,'America/Sitka');
INSERT INTO timezone VALUES(181,'America/St_Barthelemy');
INSERT INTO timezone VALUES(182,'America/St_Johns');
INSERT INTO timezone VALUES(183,'America/St_Kitts');
INSERT INTO timezone VALUES(184,'America/St_Lucia');
INSERT INTO timezone VALUES(185,'America/St_Thomas');
INSERT INTO timezone VALUES(186,'America/St_Vincent');
INSERT INTO timezone VALUES(187,'America/Swift_Current');
INSERT INTO timezone VALUES(188,'America/Tegucigalpa');
INSERT INTO timezone VALUES(189,'America/Thule');
INSERT INTO timezone VALUES(190,'America/Tijuana');
INSERT INTO timezone VALUES(191,'America/Toronto');
INSERT INTO timezone VALUES(192,'America/Tortola');
INSERT INTO timezone VALUES(193,'America/Vancouver');
INSERT INTO timezone VALUES(194,'America/Whitehorse');
INSERT INTO timezone VALUES(195,'America/Winnipeg');
INSERT INTO timezone VALUES(196,'America/Yakutat');
INSERT INTO timezone VALUES(197,'Antarctica/Casey');
INSERT INTO timezone VALUES(198,'Antarctica/Davis');
INSERT INTO timezone VALUES(199,'Antarctica/DumontDUrville');
INSERT INTO timezone VALUES(200,'Antarctica/Macquarie');
INSERT INTO timezone VALUES(201,'Antarctica/Mawson');
INSERT INTO timezone VALUES(202,'Antarctica/McMurdo');
INSERT INTO timezone VALUES(203,'Antarctica/Palmer');
INSERT INTO timezone VALUES(204,'Antarctica/Rothera');
INSERT INTO timezone VALUES(205,'Antarctica/Syowa');
INSERT INTO timezone VALUES(206,'Antarctica/Troll');
INSERT INTO timezone VALUES(207,'Antarctica/Vostok');
INSERT INTO timezone VALUES(208,'Arctic/Longyearbyen');
INSERT INTO timezone VALUES(209,'Asia/Aden');
INSERT INTO timezone VALUES(210,'Asia/Almaty');
INSERT INTO timezone VALUES(211,'Asia/Amman');
INSERT INTO timezone VALUES(212,'Asia/Anadyr');
INSERT INTO timezone VALUES(213,'Asia/Aqtau');
INSERT INTO timezone VALUES(214,'Asia/Aqtobe');
INSERT INTO timezone VALUES(215,'Asia/Ashgabat');
INSERT INTO timezone VALUES(216,'Asia/Atyrau');
INSERT INTO timezone VALUES(217,'Asia/Baghdad');
INSERT INTO timezone VALUES(218,'Asia/Bahrain');
INSERT INTO timezone VALUES(219,'Asia/Baku');
INSERT INTO timezone VALUES(220,'Asia/Bangkok');
INSERT INTO timezone VALUES(221,'Asia/Barnaul');
INSERT INTO timezone VALUES(222,'Asia/Beirut');
INSERT INTO timezone VALUES(223,'Asia/Bishkek');
INSERT INTO timezone VALUES(224,'Asia/Brunei');
INSERT INTO timezone VALUES(225,'Asia/Chita');
INSERT INTO timezone VALUES(226,'Asia/Colombo');
INSERT INTO timezone VALUES(227,'Asia/Damascus');
INSERT INTO timezone VALUES(228,'Asia/Dhaka');
INSERT INTO timezone VALUES(229,'Asia/Dili');
INSERT INTO timezone VALUES(230,'Asia/Dubai');
INSERT INTO timezone VALUES(231,'Asia/Dushanbe');
INSERT INTO timezone VALUES(232,'Asia/Famagusta');
INSERT INTO timezone VALUES(233,'Asia/Gaza');
INSERT INTO timezone VALUES(234,'Asia/Hebron');
INSERT INTO timezone VALUES(235,'Asia/Ho_Chi_Minh');
INSERT INTO timezone VALUES(236,'Asia/Hong_Kong');
INSERT INTO timezone VALUES(237,'Asia/Hovd');
INSERT INTO timezone VALUES(238,'Asia/Irkutsk');
INSERT INTO timezone VALUES(239,'Asia/Jakarta');
INSERT INTO timezone VALUES(240,'Asia/Jayapura');
INSERT INTO timezone VALUES(241,'Asia/Jerusalem');
INSERT INTO timezone VALUES(242,'Asia/Kabul');
INSERT INTO timezone VALUES(243,'Asia/Kamchatka');
INSERT INTO timezone VALUES(244,'Asia/Karachi');
INSERT INTO timezone VALUES(245,'Asia/Kathmandu');
INSERT INTO timezone VALUES(246,'Asia/Khandyga');
INSERT INTO timezone VALUES(247,'Asia/Kolkata');
INSERT INTO timezone VALUES(248,'Asia/Krasnoyarsk');
INSERT INTO timezone VALUES(249,'Asia/Kuala_Lumpur');
INSERT INTO timezone VALUES(250,'Asia/Kuching');
INSERT INTO timezone VALUES(251,'Asia/Kuwait');
INSERT INTO timezone VALUES(252,'Asia/Macau');
INSERT INTO timezone VALUES(253,'Asia/Magadan');
INSERT INTO timezone VALUES(254,'Asia/Makassar');
INSERT INTO timezone VALUES(255,'Asia/Manila');
INSERT INTO timezone VALUES(256,'Asia/Muscat');
INSERT INTO timezone VALUES(257,'Asia/Nicosia');
INSERT INTO timezone VALUES(258,'Asia/Novokuznetsk');
INSERT INTO timezone VALUES(259,'Asia/Novosibirsk');
INSERT INTO timezone VALUES(260,'Asia/Omsk');
INSERT INTO timezone VALUES(261,'Asia/Oral');
INSERT INTO timezone VALUES(262,'Asia/Phnom_Penh');
INSERT INTO timezone VALUES(263,'Asia/Pontianak');
INSERT INTO timezone VALUES(264,'Asia/Pyongyang');
INSERT INTO timezone VALUES(265,'Asia/Qatar');
INSERT INTO timezone VALUES(266,'Asia/Qostanay');
INSERT INTO timezone VALUES(267,'Asia/Qyzylorda');
INSERT INTO timezone VALUES(268,'Asia/Riyadh');
INSERT INTO timezone VALUES(269,'Asia/Sakhalin');
INSERT INTO timezone VALUES(270,'Asia/Samarkand');
INSERT INTO timezone VALUES(271,'Asia/Seoul');
INSERT INTO timezone VALUES(272,'Asia/Shanghai');
INSERT INTO timezone VALUES(273,'Asia/Singapore');
INSERT INTO timezone VALUES(274,'Asia/Srednekolymsk');
INSERT INTO timezone VALUES(275,'Asia/Taipei');
INSERT INTO timezone VALUES(276,'Asia/Tashkent');
INSERT INTO timezone VALUES(277,'Asia/Tbilisi');
INSERT INTO timezone VALUES(278,'Asia/Tehran');
INSERT INTO timezone VALUES(279,'Asia/Thimphu');
INSERT INTO timezone VALUES(280,'Asia/Tokyo');
INSERT INTO timezone VALUES(281,'Asia/Tomsk');
INSERT INTO timezone VALUES(282,'Asia/Ulaanbaatar');
INSERT INTO timezone VALUES(283,'Asia/Urumqi');
INSERT INTO timezone VALUES(284,'Asia/Ust-Nera');
INSERT INTO timezone VALUES(285,'Asia/Vientiane');
INSERT INTO timezone VALUES(286,'Asia/Vladivostok');
INSERT INTO timezone VALUES(287,'Asia/Yakutsk');
INSERT INTO timezone VALUES(288,'Asia/Yangon');
INSERT INTO timezone VALUES(289,'Asia/Yekaterinburg');
INSERT INTO timezone VALUES(290,'Asia/Yerevan');
INSERT INTO timezone VALUES(291,'Atlantic/Azores');
INSERT INTO timezone VALUES(292,'Atlantic/Bermuda');
INSERT INTO timezone VALUES(293,'Atlantic/Canary');
INSERT INTO timezone VALUES(294,'Atlantic/Cape_Verde');
INSERT INTO timezone VALUES(295,'Atlantic/Faroe');
INSERT INTO timezone VALUES(296,'Atlantic/Madeira');
INSERT INTO timezone VALUES(297,'Atlantic/Reykjavik');
INSERT INTO timezone VALUES(298,'Atlantic/South_Georgia');
INSERT INTO timezone VALUES(299,'Atlantic/St_Helena');
INSERT INTO timezone VALUES(300,'Atlantic/Stanley');
INSERT INTO timezone VALUES(301,'Australia/Adelaide');
INSERT INTO timezone VALUES(302,'Australia/Brisbane');
INSERT INTO timezone VALUES(303,'Australia/Broken_Hill');
INSERT INTO timezone VALUES(304,'Australia/Darwin');
INSERT INTO timezone VALUES(305,'Australia/Eucla');
INSERT INTO timezone VALUES(306,'Australia/Hobart');
INSERT INTO timezone VALUES(307,'Australia/Lindeman');
INSERT INTO timezone VALUES(308,'Australia/Lord_Howe');
INSERT INTO timezone VALUES(309,'Australia/Melbourne');
INSERT INTO timezone VALUES(310,'Australia/Perth');
INSERT INTO timezone VALUES(311,'Australia/Sydney');
INSERT INTO timezone VALUES(312,'Europe/Amsterdam');
INSERT INTO timezone VALUES(313,'Europe/Andorra');
INSERT INTO timezone VALUES(314,'Europe/Astrakhan');
INSERT INTO timezone VALUES(315,'Europe/Athens');
INSERT INTO timezone VALUES(316,'Europe/Belgrade');
INSERT INTO timezone VALUES(317,'Europe/Berlin');
INSERT INTO timezone VALUES(318,'Europe/Bratislava');
INSERT INTO timezone VALUES(319,'Europe/Brussels');
INSERT INTO timezone VALUES(320,'Europe/Bucharest');
INSERT INTO timezone VALUES(321,'Europe/Budapest');
INSERT INTO timezone VALUES(322,'Europe/Busingen');
INSERT INTO timezone VALUES(323,'Europe/Chisinau');
INSERT INTO timezone VALUES(324,'Europe/Copenhagen');
INSERT INTO timezone VALUES(325,'Europe/Dublin');
INSERT INTO timezone VALUES(326,'Europe/Gibraltar');
INSERT INTO timezone VALUES(327,'Europe/Guernsey');
INSERT INTO timezone VALUES(328,'Europe/Helsinki');
INSERT INTO timezone VALUES(329,'Europe/Isle_of_Man');
INSERT INTO timezone VALUES(330,'Europe/Istanbul');
INSERT INTO timezone VALUES(331,'Europe/Jersey');
INSERT INTO timezone VALUES(332,'Europe/Kaliningrad');
INSERT INTO timezone VALUES(333,'Europe/Kirov');
INSERT INTO timezone VALUES(334,'Europe/Kyiv');
INSERT INTO timezone VALUES(335,'Europe/Lisbon');
INSERT INTO timezone VALUES(336,'Europe/Ljubljana');
INSERT INTO timezone VALUES(337,'Europe/London');
INSERT INTO timezone VALUES(338,'Europe/Luxembourg');
INSERT INTO timezone VALUES(339,'Europe/Madrid');
INSERT INTO timezone VALUES(340,'Europe/Malta');
INSERT INTO timezone VALUES(341,'Europe/Mariehamn');
INSERT INTO timezone VALUES(342,'Europe/Minsk');
INSERT INTO timezone VALUES(343,'Europe/Monaco');
INSERT INTO timezone VALUES(344,'Europe/Moscow');
INSERT INTO timezone VALUES(345,'Europe/Oslo');
INSERT INTO timezone VALUES(346,'Europe/Paris');
INSERT INTO timezone VALUES(347,'Europe/Podgorica');
INSERT INTO timezone VALUES(348,'Europe/Prague');
INSERT INTO timezone VALUES(349,'Europe/Riga');
INSERT INTO timezone VALUES(350,'Europe/Rome');
INSERT INTO timezone VALUES(351,'Europe/Samara');
INSERT INTO timezone VALUES(352,'Europe/San_Marino');
INSERT INTO timezone VALUES(353,'Europe/Sarajevo');
INSERT INTO timezone VALUES(354,'Europe/Saratov');
INSERT INTO timezone VALUES(355,'Europe/Simferopol');
INSERT INTO timezone VALUES(356,'Europe/Skopje');
INSERT INTO timezone VALUES(357,'Europe/Sofia');
INSERT INTO timezone VALUES(358,'Europe/Stockholm');
INSERT INTO timezone VALUES(359,'Europe/Tallinn');
INSERT INTO timezone VALUES(360,'Europe/Tirane');
INSERT INTO timezone VALUES(361,'Europe/Ulyanovsk');
INSERT INTO timezone VALUES(362,'Europe/Vaduz');
INSERT INTO timezone VALUES(363,'Europe/Vatican');
INSERT INTO timezone VALUES(364,'Europe/Vienna');
INSERT INTO timezone VALUES(365,'Europe/Vilnius');
INSERT INTO timezone VALUES(366,'Europe/Volgograd');
INSERT INTO timezone VALUES(367,'Europe/Warsaw');
INSERT INTO timezone VALUES(368,'Europe/Zagreb');
INSERT INTO timezone VALUES(369,'Europe/Zurich');
INSERT INTO timezone VALUES(370,'Indian/Antananarivo');
INSERT INTO timezone VALUES(371,'Indian/Chagos');
INSERT INTO timezone VALUES(372,'Indian/Christmas');
INSERT INTO timezone VALUES(373,'Indian/Cocos');
INSERT INTO timezone VALUES(374,'Indian/Comoro');
INSERT INTO timezone VALUES(375,'Indian/Kerguelen');
INSERT INTO timezone VALUES(376,'Indian/Mahe');
INSERT INTO timezone VALUES(377,'Indian/Maldives');
INSERT INTO timezone VALUES(378,'Indian/Mauritius');
INSERT INTO timezone VALUES(379,'Indian/Mayotte');
INSERT INTO timezone VALUES(380,'Indian/Reunion');
INSERT INTO timezone VALUES(381,'Pacific/Apia');
INSERT INTO timezone VALUES(382,'Pacific/Auckland');
INSERT INTO timezone VALUES(383,'Pacific/Bougainville');
INSERT INTO timezone VALUES(384,'Pacific/Chatham');
INSERT INTO timezone VALUES(385,'Pacific/Chuuk');
INSERT INTO timezone VALUES(386,'Pacific/Easter');
INSERT INTO timezone VALUES(387,'Pacific/Efate');
INSERT INTO timezone VALUES(388,'Pacific/Fakaofo');
INSERT INTO timezone VALUES(389,'Pacific/Fiji');
INSERT INTO timezone VALUES(390,'Pacific/Funafuti');
INSERT INTO timezone VALUES(391,'Pacific/Galapagos');
INSERT INTO timezone VALUES(392,'Pacific/Gambier');
INSERT INTO timezone VALUES(393,'Pacific/Guadalcanal');
INSERT INTO timezone VALUES(394,'Pacific/Guam');
INSERT INTO timezone VALUES(395,'Pacific/Honolulu');
INSERT INTO timezone VALUES(396,'Pacific/Kanton');
INSERT INTO timezone VALUES(397,'Pacific/Kiritimati');
INSERT INTO timezone VALUES(398,'Pacific/Kosrae');
INSERT INTO timezone VALUES(399,'Pacific/Kwajalein');
INSERT INTO timezone VALUES(400,'Pacific/Majuro');
INSERT INTO timezone VALUES(401,'Pacific/Marquesas');
INSERT INTO timezone VALUES(402,'Pacific/Midway');
INSERT INTO timezone VALUES(403,'Pacific/Nauru');
INSERT INTO timezone VALUES(404,'Pacific/Niue');
INSERT INTO timezone VALUES(405,'Pacific/Norfolk');
INSERT INTO timezone VALUES(406,'Pacific/Noumea');
INSERT INTO timezone VALUES(407,'Pacific/Pago_Pago');
INSERT INTO timezone VALUES(408,'Pacific/Palau');
INSERT INTO timezone VALUES(409,'Pacific/Pitcairn');
INSERT INTO timezone VALUES(410,'Pacific/Pohnpei');
INSERT INTO timezone VALUES(411,'Pacific/Port_Moresby');
INSERT INTO timezone VALUES(412,'Pacific/Rarotonga');
INSERT INTO timezone VALUES(413,'Pacific/Saipan');
INSERT INTO timezone VALUES(414,'Pacific/Tahiti');
INSERT INTO timezone VALUES(415,'Pacific/Tarawa');
INSERT INTO timezone VALUES(416,'Pacific/Tongatapu');
INSERT INTO timezone VALUES(417,'Pacific/Wake');
INSERT INTO timezone VALUES(418,'Pacific/Wallis');
INSERT INTO timezone VALUES(419,'UTC');
CREATE TABLE user (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, timezone_id INTEGER DEFAULT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, user_name VARCHAR(64) NOT NULL, first_name VARCHAR(64) NOT NULL, last_name VARCHAR(64) NOT NULL, email VARCHAR(128) NOT NULL, password VARCHAR(255) NOT NULL, role VARCHAR(255) NOT NULL, mfa BOOLEAN NOT NULL, mfa_secret VARCHAR(64) NOT NULL, status BOOLEAN NOT NULL, CONSTRAINT FK_8D93D6493FE997DE FOREIGN KEY (timezone_id) REFERENCES timezone (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
INSERT INTO user VALUES(1,419,'2026-11-01 10:00:00','2026-11-01 10:00:00','admin','Ann','Admin','admin@example.test','$2a$10$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234','ROLE_ADMIN',0,'',1);
CREATE TABLE user_sites (user_id INTEGER NOT NULL, site_id INTEGER NOT NULL, PRIMARY KEY(user_id, site_id), CONSTRAINT FK_5EC2513BA76ED395 FOREIGN KEY (user_id) REFERENCES user (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE, CONSTRAINT FK_5EC2513BF6BD1646 FOREIGN KEY (site_id) REFERENCES site (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE);
INSERT INTO user_sites VALUES(1,1);
CREATE TABLE vhost_template (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, name VARCHAR(255) NOT NULL, template CLOB NOT NULL, root_directory VARCHAR(255) DEFAULT NULL, php_version VARCHAR(255) DEFAULT NULL, varnish_cache_settings CLOB DEFAULT NULL, type INTEGER NOT NULL);
CREATE TABLE w3panel_schema_migrations (
		version INTEGER PRIMARY KEY NOT NULL,
		name TEXT NOT NULL,
		applied_at TEXT NOT NULL
	);
INSERT INTO w3panel_schema_migrations VALUES(1,'base_schema','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(2,'w3panel_session','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(3,'w3panel_mfa_state','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(4,'w3panel_event_index','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(5,'database_server_port_unique','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(6,'certificate_challenge','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(8,'site_metrics','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(9,'dns_order','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(10,'site_redis','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(11,'site_redis_limit','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(12,'site_waf','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(13,'user_skin','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(14,'sftp_user','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(15,'site_login_limit','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(16,'app_operation','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(17,'instance_metrics_index','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(18,'site_access','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(19,'acmedns_account','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(20,'acmedns_panel_account','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(21,'remote_backup_orphan_excludes','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(22,'certificate_order','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(23,'app_socket','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(24,'antivirus','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(25,'antivirus_quarantine','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(26,'site_login','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(27,'site_password','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(28,'ssh_sftp_single','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(29,'ftp_accounts','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(30,'site_operation','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(31,'site_limits','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(32,'site_disk_limit','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(33,'site_disk_quota','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(34,'site_uptime','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(35,'site_page_cache','2026-12-04 02:58:45');
INSERT INTO w3panel_schema_migrations VALUES(36,'module_migration','2026-12-04 02:58:45');
CREATE TABLE w3panel_session (
    id_hash TEXT PRIMARY KEY NOT NULL,
    data TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
);
CREATE TABLE w3panel_mfa_state (
    user_id INTEGER PRIMARY KEY NOT NULL,
    last_time_slice INTEGER NOT NULL,
    CONSTRAINT fk_w3panel_mfa_state_user FOREIGN KEY (user_id) REFERENCES user (id) ON DELETE CASCADE
);
CREATE TABLE w3panel_site_cpu (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    value REAL NOT NULL
);
CREATE TABLE w3panel_site_memory (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    value INTEGER NOT NULL
);
CREATE TABLE w3panel_site_disk_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    value INTEGER NOT NULL
);
CREATE TABLE w3panel_dns_order (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    domains TEXT NOT NULL,
    order_url TEXT NOT NULL,
    challenges TEXT NOT NULL,
    expires_at DATETIME DEFAULT NULL,
    status VARCHAR(16) NOT NULL,
    renew_certificate_id INTEGER DEFAULT NULL REFERENCES certificate (id) ON DELETE SET NULL,
    last_error TEXT DEFAULT NULL
);
CREATE TABLE w3panel_site_redis (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    max_memory_mb INTEGER NOT NULL
);
CREATE TABLE w3panel_site_redis_limit (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    updated_at DATETIME NOT NULL,
    max_memory_mb INTEGER NOT NULL
);
CREATE TABLE w3panel_site_waf (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    mode VARCHAR(16) NOT NULL,
    profile VARCHAR(16) NOT NULL
);
CREATE TABLE w3panel_site_waf_exclusion (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    rule_id INTEGER NOT NULL,
    path VARCHAR(255) NOT NULL DEFAULT '',
    note VARCHAR(255) NOT NULL DEFAULT ''
);
CREATE TABLE w3panel_user_skin (
    user_id INTEGER PRIMARY KEY NOT NULL REFERENCES user (id) ON DELETE CASCADE,
    updated_at DATETIME NOT NULL,
    skin VARCHAR(32) NOT NULL
);
CREATE TABLE w3panel_sftp_user (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    user_name VARCHAR(32) NOT NULL,
    ssh_keys TEXT DEFAULT NULL,
    password_set INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE w3panel_site_login_limit (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT 0,
    path VARCHAR(255) NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 5
);
CREATE TABLE w3panel_app_operation (
    id VARCHAR(32) PRIMARY KEY NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    application VARCHAR(100) NOT NULL,
    reference VARCHAR(128) NOT NULL,
    user_name VARCHAR(255) NOT NULL,
    user_role VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    finished_at DATETIME NULL
);
CREATE TABLE w3panel_site_access (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    ssh INTEGER NOT NULL,
    sftp INTEGER NOT NULL,
    ftp VARCHAR(8) NOT NULL CHECK (ftp IN ('ftps', 'ftp', 'off'))
, password INTEGER NOT NULL DEFAULT 0);
INSERT INTO w3panel_site_access VALUES(1,1,1,'ftps',1);
INSERT INTO w3panel_site_access VALUES(2,0,0,'off',0);
INSERT INTO w3panel_site_access VALUES(3,0,1,'ftp',0);
CREATE TABLE w3panel_acmedns_account (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    record_name VARCHAR(255) NOT NULL,
    username VARCHAR(64) NOT NULL,
    password TEXT NOT NULL,
    subdomain VARCHAR(64) NOT NULL,
    fulldomain VARCHAR(255) NOT NULL,
    cname_ok INTEGER NOT NULL DEFAULT 0,
    cname_checked_at DATETIME DEFAULT NULL
);
CREATE TABLE w3panel_acmedns_panel_account (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    created_at DATETIME NOT NULL,
    record_name VARCHAR(255) NOT NULL,
    username VARCHAR(64) NOT NULL,
    password TEXT NOT NULL,
    subdomain VARCHAR(64) NOT NULL,
    fulldomain VARCHAR(255) NOT NULL,
    cname_ok INTEGER NOT NULL DEFAULT 0,
    cname_checked_at DATETIME DEFAULT NULL
);
CREATE TABLE w3panel_certificate_order (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL
);
CREATE TABLE antivirus_scan (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    kind VARCHAR(16) NOT NULL,
    status VARCHAR(16) NOT NULL,
    requested_by VARCHAR(180) DEFAULT NULL,
    created_at DATETIME NOT NULL,
    started_at DATETIME DEFAULT NULL,
    finished_at DATETIME DEFAULT NULL,
    files INTEGER NOT NULL DEFAULT 0,
    skipped INTEGER NOT NULL DEFAULT 0,
    found INTEGER NOT NULL DEFAULT 0,
    signatures VARCHAR(255) DEFAULT NULL,
    message CLOB DEFAULT NULL
);
CREATE TABLE antivirus_finding (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    scan_id INTEGER DEFAULT NULL REFERENCES antivirus_scan (id) ON DELETE SET NULL,
    path VARCHAR(4096) NOT NULL,
    signature VARCHAR(255) NOT NULL,
    status VARCHAR(16) NOT NULL,
    first_seen_at DATETIME NOT NULL,
    last_seen_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
, quarantine_id VARCHAR(64) DEFAULT NULL, sha256 VARCHAR(64) DEFAULT NULL);
CREATE TABLE antivirus_site (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    exclusions CLOB NOT NULL DEFAULT '',
    updated_at DATETIME NOT NULL
);
CREATE TABLE w3panel_site_login (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    ssh_keys TEXT NOT NULL DEFAULT '',
    password_set INTEGER NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL
, ftp_password_hash TEXT NOT NULL DEFAULT '', ssh_password_hash TEXT NOT NULL DEFAULT '');
INSERT INTO w3panel_site_login VALUES(1,'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEm8 essai',1,'2026-11-01 10:00:00','','$6$essai$hash');
CREATE TABLE w3panel_ftp_account (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    directory TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    unavailable TEXT NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    UNIQUE (site_id, name)
);
CREATE TABLE w3panel_site_operation (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    kind VARCHAR(32) NOT NULL,
    status VARCHAR(16) NOT NULL,
    lines TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    user_name VARCHAR(255) NOT NULL,
    created_at DATETIME NOT NULL,
    finished_at DATETIME NULL,
    dismissed_at DATETIME NULL,
    UNIQUE (site_id, kind)
);
CREATE TABLE w3panel_site_limits (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    memory_mb INTEGER NOT NULL,
    cpu_percent INTEGER NOT NULL,
    tasks_max INTEGER NOT NULL,
    updated_at DATETIME NOT NULL
, disk_mb INTEGER NOT NULL DEFAULT 0);
CREATE TABLE w3panel_site_disk_quota (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    used_kib INTEGER NOT NULL,
    soft_kib INTEGER NOT NULL,
    hard_kib INTEGER NOT NULL,
    grace_until DATETIME,
    level INTEGER NOT NULL DEFAULT 0,
    alerted_level INTEGER NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL
);
CREATE TABLE w3panel_site_uptime (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    up INTEGER NOT NULL DEFAULT 1,
    failures INTEGER NOT NULL DEFAULT 0,
    last_code INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    down_since DATETIME,
    alerted INTEGER NOT NULL DEFAULT 0,
    checked_at DATETIME NOT NULL
);
CREATE TABLE w3panel_site_page_cache (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    controller VARCHAR(32) NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    purge_token VARCHAR(128) NOT NULL,
    cache_lifetime INTEGER NOT NULL,
    excludes TEXT NOT NULL DEFAULT '[]',
    excluded_params TEXT NOT NULL DEFAULT '[]',
    size_mib INTEGER,
    updated_at DATETIME NOT NULL
);
CREATE TABLE w3panel_module_migration (
    module VARCHAR(32) NOT NULL,
    version INTEGER NOT NULL,
    name VARCHAR(128) NOT NULL,
    applied_at DATETIME NOT NULL,
    PRIMARY KEY (module, version)
);
DELETE FROM sqlite_sequence;
INSERT INTO sqlite_sequence VALUES('timezone',419);
INSERT INTO sqlite_sequence VALUES('firewall_rule',8);
INSERT INTO sqlite_sequence VALUES('config',1);
INSERT INTO sqlite_sequence VALUES('user',1);
INSERT INTO sqlite_sequence VALUES('site',3);
INSERT INTO sqlite_sequence VALUES('database',1);
INSERT INTO sqlite_sequence VALUES('cron_job',1);
CREATE INDEX IDX_4DB9D91CA76ED395 ON announcement (user_id);
CREATE INDEX IDX_A550064AF6BD1646 ON blocked_bot (site_id);
CREATE INDEX IDX_3B25854BF6BD1646 ON blocked_ip (site_id);
CREATE UNIQUE INDEX UNIQ_219CDA4A539B0606 ON certificate (uid);
CREATE INDEX IDX_219CDA4AF6BD1646 ON certificate (site_id);
CREATE UNIQUE INDEX UNIQ_D48A2F7C8A90ABA9 ON config ("key");
CREATE INDEX IDX_8E6EB8EF6BD1646 ON cron_job (site_id);
CREATE UNIQUE INDEX UNIQ_C953062E5E237E06 ON "database" (name);
CREATE INDEX IDX_C953062EF6BD1646 ON "database" (site_id);
CREATE INDEX IDX_C953062EF57A233E ON "database" (database_server_id);
CREATE UNIQUE INDEX host_port_user_name_idx ON database_server (host, port, user_name);
CREATE UNIQUE INDEX UNIQ_FFEE940524A232CF ON database_user (user_name);
CREATE INDEX IDX_FFEE9405F0AA09DB ON database_user (database_id);
CREATE UNIQUE INDEX UNIQ_7637DEE324A232CF ON ftp_user (user_name);
CREATE INDEX IDX_7637DEE3F6BD1646 ON ftp_user (site_id);
CREATE UNIQUE INDEX UNIQ_5EE5CF52F6BD1646 ON nodejs_settings (site_id);
CREATE UNIQUE INDEX UNIQ_6E4D4475F6BD1646 ON php_settings (site_id);
CREATE UNIQUE INDEX UNIQ_E02B3E9CF6BD1646 ON python_settings (site_id);
CREATE UNIQUE INDEX UNIQ_694309E4F3FF5361 ON site (domain_name);
CREATE UNIQUE INDEX UNIQ_694309E48D93D649 ON site (user);
CREATE UNIQUE INDEX UNIQ_694309E46C181051 ON site (basic_auth_id);
CREATE UNIQUE INDEX UNIQ_694309E499223FFD ON site (certificate_id);
CREATE UNIQUE INDEX UNIQ_694309E4957BE2C6 ON site (nodejs_settings_id);
CREATE UNIQUE INDEX UNIQ_694309E4A803D8C9 ON site (php_settings_id);
CREATE UNIQUE INDEX UNIQ_694309E47F316679 ON site (python_settings_id);
CREATE UNIQUE INDEX UNIQ_684E5FD424A232CF ON ssh_user (user_name);
CREATE INDEX IDX_684E5FD4F6BD1646 ON ssh_user (site_id);
CREATE UNIQUE INDEX UNIQ_3701B2975E237E06 ON timezone (name);
CREATE UNIQUE INDEX UNIQ_8D93D64924A232CF ON user (user_name);
CREATE UNIQUE INDEX UNIQ_8D93D649E7927C74 ON user (email);
CREATE UNIQUE INDEX UNIQ_8D93D649CC566FA5 ON user (mfa_secret);
CREATE INDEX IDX_8D93D6493FE997DE ON user (timezone_id);
CREATE INDEX IDX_5EC2513BA76ED395 ON user_sites (user_id);
CREATE INDEX IDX_5EC2513BF6BD1646 ON user_sites (site_id);
CREATE UNIQUE INDEX UNIQ_AEB24235E237E06 ON vhost_template (name);
CREATE INDEX idx_w3panel_session_last_seen ON w3panel_session (last_seen_at);
CREATE INDEX w3panel_idx_event_created_at ON event (created_at);
CREATE INDEX w3panel_idx_site_cpu_site_created ON w3panel_site_cpu (site_id, created_at);
CREATE INDEX w3panel_idx_site_cpu_created ON w3panel_site_cpu (created_at);
CREATE INDEX w3panel_idx_site_memory_site_created ON w3panel_site_memory (site_id, created_at);
CREATE INDEX w3panel_idx_site_memory_created ON w3panel_site_memory (created_at);
CREATE INDEX w3panel_idx_site_disk_usage_site_created ON w3panel_site_disk_usage (site_id, created_at);
CREATE UNIQUE INDEX w3panel_dns_order_site_idx ON w3panel_dns_order (site_id);
CREATE UNIQUE INDEX w3panel_site_waf_exclusion_unique ON w3panel_site_waf_exclusion (site_id, rule_id, path);
CREATE UNIQUE INDEX w3panel_sftp_user_name ON w3panel_sftp_user (user_name);
CREATE INDEX w3panel_sftp_user_site ON w3panel_sftp_user (site_id);
CREATE INDEX w3panel_app_operation_status ON w3panel_app_operation (status);
CREATE INDEX w3panel_idx_instance_cpu_created ON instance_cpu (created_at);
CREATE INDEX w3panel_idx_instance_memory_created ON instance_memory (created_at);
CREATE INDEX w3panel_idx_instance_disk_usage_disk_created ON instance_disk_usage (disk, created_at);
CREATE INDEX w3panel_idx_instance_load_average_period_created ON instance_load_average (period, created_at);
CREATE UNIQUE INDEX w3panel_acmedns_account_record_idx ON w3panel_acmedns_account (site_id, record_name);
CREATE UNIQUE INDEX w3panel_acmedns_panel_account_record_idx ON w3panel_acmedns_panel_account (record_name);
CREATE INDEX w3panel_certificate_order_site_idx ON w3panel_certificate_order (site_id, created_at);
CREATE UNIQUE INDEX nodejs_settings_port_idx ON nodejs_settings (port) WHERE app_socket = 0;
CREATE UNIQUE INDEX python_settings_port_idx ON python_settings (port) WHERE app_socket = 0;
CREATE INDEX antivirus_scan_site_idx ON antivirus_scan (site_id, id);
CREATE INDEX antivirus_scan_status_idx ON antivirus_scan (status);
CREATE INDEX antivirus_finding_site_idx ON antivirus_finding (site_id, status);
CREATE INDEX w3panel_ftp_account_site ON w3panel_ftp_account (site_id);
COMMIT;
