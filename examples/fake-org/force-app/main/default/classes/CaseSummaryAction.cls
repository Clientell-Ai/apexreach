public class CaseSummaryAction {
    @InvocableMethod(label='Summarise open cases')
    public static List<String> run(List<Id> accountIds) {
        List<String> out = new List<String>();
        for (Case c : [SELECT Subject, Status FROM Case WHERE AccountId IN :accountIds AND IsClosed = false]) {
            out.add(c.Subject + ' (' + c.Status + ')');
        }
        return out;
    }
}
