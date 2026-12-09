-- @@@ shop
CREATE DATABASE shop CHARACTER SET latin1 COLLATE latin1_swedish_ci;
USE shop;
SET NAMES latin1;
DELIMITER ;;
CREATE PROCEDURE greet(IN who VARCHAR(40)) BEGIN
  -- says hello
  SELECT CONCAT('hello ', who); /* to who */
END;;
DELIMITER ;
SET NAMES utf8mb4;
ALTER DATABASE shop CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE TABLE customers (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(80) NOT NULL,
  bio TEXT,
  avatar BLOB,
  prefs JSON,
  born DATE,
  created DATETIME NOT NULL DEFAULT '2026-01-02 03:04:05',
  score DECIMAL(12, 3),
  ratio DOUBLE,
  active BOOLEAN
) ENGINE=InnoDB;
INSERT INTO customers (name, bio, avatar, prefs, born, score, ratio, active) VALUES
  ('Ada Lovelace', 'first programmer', X'DEADBEEF', '{"theme": "dark", "n": [1, 2, 3]}', '1815-12-10', 1234.5, 0.5, 1),
  ('Юлія Українка', 'Ünï©ødé 日本語 🙂', X'00FF00', '{"unicode": "日本語"}', '1871-02-25', -7.125, NULL, 0),
  ('Null Person', NULL, NULL, NULL, NULL, NULL, NULL, NULL);
CREATE TABLE orders (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  customer_id INT NOT NULL,
  total DECIMAL(10, 2) NOT NULL,
  placed DATETIME NOT NULL DEFAULT '2026-02-03 04:05:06',
  note TEXT,
  touched TINYINT NOT NULL DEFAULT 0,
  FOREIGN KEY (customer_id) REFERENCES customers (id)
) ENGINE=InnoDB;
INSERT INTO orders (customer_id, total, note)
  SELECT 1 + s.seq % 3, s.seq * 1.25, CONCAT('order ', s.seq)
  FROM (SELECT a.n + 10 * b.n + 100 * c.n + 1 AS seq FROM
    (SELECT 0 n UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5 UNION SELECT 6 UNION SELECT 7 UNION SELECT 8 UNION SELECT 9) a,
    (SELECT 0 n UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5 UNION SELECT 6 UNION SELECT 7 UNION SELECT 8 UNION SELECT 9) b,
    (SELECT 0 n UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4) c) s;
CREATE TABLE log (id INT AUTO_INCREMENT PRIMARY KEY, what VARCHAR(40) NOT NULL, at DATETIME NOT NULL) ENGINE=InnoDB;
CREATE TABLE ledger (id INT AUTO_INCREMENT PRIMARY KEY, trail VARCHAR(40)) ENGINE=InnoDB;
CREATE VIEW order_totals AS SELECT customer_id, SUM(total) AS total FROM orders GROUP BY customer_id;
SET NAMES latin1;
DELIMITER ;;
CREATE FUNCTION double_it(x INT) RETURNS INT DETERMINISTIC BEGIN RETURN x * 2; END;;
DELIMITER ;
ALTER DATABASE shop COLLATE utf8mb4_general_ci;
DELIMITER ;;
CREATE TRIGGER orders_touch BEFORE INSERT ON orders FOR EACH ROW BEGIN
  # marks the row
  SET NEW.touched = 1;
END;;
CREATE TRIGGER `shop`.`ledger_c` BEFORE INSERT ON `shop`.`ledger` FOR EACH ROW SET NEW.trail = CONCAT(IFNULL(NEW.trail, ''), 'c');;
CREATE TRIGGER ledger_a BEFORE INSERT ON ledger FOR EACH ROW FOLLOWS ledger_c SET NEW.trail = CONCAT(IFNULL(NEW.trail, ''), 'a');;
CREATE TRIGGER ledger_b BEFORE INSERT ON ledger FOR EACH ROW PRECEDES ledger_c SET NEW.trail = CONCAT(IFNULL(NEW.trail, ''), 'b');;
DELIMITER ;
ALTER DATABASE shop COLLATE utf8mb4_unicode_ci;
INSERT INTO ledger (trail) VALUES (NULL);
DELIMITER ;;
CREATE EVENT tick ON SCHEDULE EVERY 1 HOUR STARTS CURRENT_TIMESTAMP + INTERVAL 4 SECOND ON COMPLETION PRESERVE ENABLE DO BEGIN
  -- hourly
  INSERT INTO shop.log (what, at) VALUES ('tick', NOW());
END;;
CREATE EVENT notes ON SCHEDULE EVERY 1 YEAR STARTS CURRENT_TIMESTAMP + INTERVAL 1 YEAR ON COMPLETION PRESERVE ENABLE DO INSERT INTO shop.log (what, at) VALUES ('first
DELIMITER ;
last', NOW());;
DELIMITER ;
SET NAMES utf8mb4;
CREATE USER 'shop_app'@'%' IDENTIFIED BY 'e2e-shop-app-password';
GRANT SELECT, INSERT, UPDATE ON shop.* TO 'shop_app'@'%';
-- @@@ shop8
USE shop;
CREATE TABLE modern (id INT PRIMARY KEY, name VARCHAR(40) COLLATE utf8mb4_0900_ai_ci, tag VARCHAR(40) COLLATE utf8mb4_0900_as_cs) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
INSERT INTO modern VALUES (1, 'Zoë', 'a'), (2, 'zoe', 'B');
-- @@@ shop_mariadb
USE shop;
CREATE ROLE shop_role;
CREATE DEFINER = shop_role EVENT role_tick ON SCHEDULE EVERY 1 YEAR STARTS CURRENT_TIMESTAMP + INTERVAL 1 YEAR ON COMPLETION PRESERVE ENABLE DO INSERT INTO shop.log (what, at) VALUES ('role', NOW());
-- @@@ shop_mysql
USE shop;
CREATE DEFINER = 'gone'@'%' SQL SECURITY DEFINER VIEW gone_view AS SELECT id FROM customers;
-- @@@ weird
CREATE DATABASE `we``ird db`;
CREATE TABLE `we``ird db`.`t``1` (id INT PRIMARY KEY, v VARCHAR(40)) ENGINE=InnoDB;
INSERT INTO `we``ird db`.`t``1` VALUES (1, 'one'), (2, 'two ''quoted'' "double"');
CREATE TABLE `we``ird db`.legacy (id INT PRIMARY KEY, v VARCHAR(40)) ENGINE=MyISAM;
INSERT INTO `we``ird db`.legacy VALUES (1, 'myisam one'), (2, 'myisam two');
