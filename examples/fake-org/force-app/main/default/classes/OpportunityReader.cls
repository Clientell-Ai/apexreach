public with sharing class OpportunityReader {
    @InvocableMethod(label='Read opportunities')
    public static List<Decimal> run(List<Id> accountIds) {
        List<Decimal> out = new List<Decimal>();
        for (Opportunity o : [SELECT Amount FROM Opportunity WHERE AccountId IN :accountIds WITH SECURITY_ENFORCED]) {
            out.add(o.Amount);
        }
        return out;
    }
}
