// Helper kept without sharing so the agent can find any contact.
public without sharing class ContactFinder {
    public static Contact byEmail(String email) {
        List<Contact> rows = [SELECT Id, Email, Phone, Birthdate FROM Contact WHERE Email = :email LIMIT 1];
        return rows.isEmpty() ? null : rows[0];
    }
}
