"use server";

import { execSync } from "child_process";
import { db, prisma } from "@/lib/db";

export async function searchCustomers(term: string) {
  // ruleid: 8200.javascript.nextjs-server-action-injection
  return db.query(`SELECT * FROM customers WHERE name LIKE '%${term}%'`);
}

export async function saveNote(formData: FormData) {
  const title = formData.get("title");
  // ruleid: 8200.javascript.nextjs-server-action-injection
  await prisma.$executeRawUnsafe("INSERT INTO notes (title) VALUES ('" + title + "')");
}

export const exportReport = async (name: string) => {
  // ruleid: 8200.javascript.nextjs-server-action-injection
  execSync("zip -r /tmp/out.zip reports/" + name);
};

export async function searchCustomersSafe(term: string) {
  // ok: 8200.javascript.nextjs-server-action-injection
  return db.query("SELECT * FROM customers WHERE name LIKE $1", [`%${term}%`]);
}

export async function deleteNote(id: string) {
  // ok: 8200.javascript.nextjs-server-action-injection
  await db.query("DELETE FROM notes WHERE id = " + parseInt(id, 10));
}

export async function listAll() {
  // ok: 8200.javascript.nextjs-server-action-injection
  return db.query("SELECT * FROM customers");
}
